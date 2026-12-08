#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>

#include "driver/uart.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_rom_crc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

/*
 * ============================================================================
 * UARTgen - Přijímač / Monitor provozu + Echo pro RTT (ESP32-S3 #2)
 * ============================================================================
 * Úkol: Přijímat proud bajtů z UAR T1 rychlostí 2 000 000 bps (2 Mbps),
 *       hledat v něm datové rámce z vysílače, kontrolovat integritu dat
 *       (CRC32, obsah PRNG payloadu, návaznost sekvenčních čísel), pravidelně
 *       vracet krátké 14B Echo s časovou značkou `t_tx` a každou sekundu
 *       vypisovat rychlost, celkové RTT (v us) a čítače chyb do konzole.
 */

/* Parametry UART příjmu a zpětného Echo vysílání */
#define UART_PORT       UART_NUM_1   /* UART0 zůstává pro výpis logů na USB-UART */
#define TX_GPIO         17           /* Zpětný výstup TX -> propojit na RX (GPIO 18) vysílače */
#define RX_GPIO         18           /* Vstup RX <- propojit na TX (GPIO 17) vysílače */
#define UART_BAUD       2000000      /* Musí přesně odpovídat rychlosti vysílače */
#define RX_BUF_SIZE     32768        /* Velký 32 KB kruhový buffer v RAM proti přetečení při 2 Mbps */
#define EVENT_Q_SIZE    32           /* Hloubka fronty UART událostí z přerušení */
#define REPORT_MS       1000         /* Interval výpisu statistiky do konzole (ms) */

/* Konstanty očekávaného formátu rámce a 14B Echo odpovědi */
#define FRAME_MAGIC_0   0xAAU
#define FRAME_MAGIC_1   0x55U
#define HEADER_SIZE     20U          /* 2B magic + 4B seq + 2B len + 8B t_tx + 4B last_rtt_us */
#define CRC_SIZE        4U
#define OVERHEAD_SIZE   (HEADER_SIZE + CRC_SIZE)
#define MAX_PAYLOAD     2048U
#define MAX_FRAME_SIZE  (OVERHEAD_SIZE + MAX_PAYLOAD)
#define ECHO_SIZE       14U          /* 2B magic + 8B t_tx + 4B CRC32 */

static const char *TAG = "UART_RX";

/* Stavy proudového parseru, který skládá rámce bajt po bajtu */
typedef enum {
    STATE_SYNC_0 = 0,  /* Čeká na první synchronizační bajt 0xAA */
    STATE_SYNC_1,      /* Čeká na druhý synchronizační bajt 0x55 */
    STATE_HEADER,      /* Načítá zbytek 20B hlavičky (seq + len + t_tx + last_rtt_us) */
    STATE_BODY,        /* Načítá payload + 4B CRC32 */
} parse_state_t;

typedef struct {
    parse_state_t state;
    uint8_t buf[MAX_FRAME_SIZE];
    size_t pos;
    size_t expected_len;
    uint16_t payload_len;
    bool synced;
    uint32_t last_seq;

    /* Počítadla úspěšně přijatých dat, poslední RTT a případných chyb */
    uint64_t frames_ok;
    uint64_t payload_bytes;
    uint64_t wire_bytes;
    uint32_t last_rtt_us;
    uint64_t crc_errors;      /* Nesedí kontrolní součet CRC32 */
    uint64_t pattern_errors;  /* Nesedí vygenerovaný PRNG obsah payloadu */
    uint64_t seq_gaps;        /* Skok v sekvenčním čísle = ztracený paket */
    uint64_t fifo_ovf;        /* Přetečení 128B hardwarového RX FIFO */
    uint64_t buf_full;        /* Přetečení 32KB softwarového RX ring bufferu */
    uint64_t frame_err;       /* Chyba UART rámce na lince (např. špatný stop bit / rušení) */
} rx_stats_t;

static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;
static rx_stats_t s_rx;
static QueueHandle_t s_uart_queue;

static inline void put_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void put_u64_le(uint8_t *p, uint64_t v)
{
    put_u32_le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    put_u32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint16_t get_u16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t get_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline uint64_t get_u64_le(const uint8_t *p)
{
    return (uint64_t)get_u32_le(p) | ((uint64_t)get_u32_le(p + 4) << 32);
}

/* Stejný PRNG algoritmus jako na vysílači pro kontrolu každého bajtu payloadu */
static inline uint32_t xorshift32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static bool verify_payload(uint32_t seq, const uint8_t *src, uint16_t len)
{
    uint32_t prng = seq ^ 0xA5A55A5AU;
    if (prng == 0U) {
        prng = 0x13579BDFU;
    }

    size_t i = 0;
    while (i + 4U <= len) {
        if (get_u32_le(src + i) != xorshift32(&prng)) {
            return false;
        }
        i += 4U;
    }
    if (i < len) {
        uint32_t r = xorshift32(&prng);
        while (i < len) {
            if (src[i++] != (uint8_t)(r & 0xFFU)) {
                return false;
            }
            r >>= 8;
        }
    }
    return true;
}

/* Pošle krátké 14B Echo s časovou značkou zpět vysílači (vejde se rovnou do 128B TX FIFO) */
static void send_echo(uint64_t t_tx)
{
    uint8_t echo[ECHO_SIZE];
    echo[0] = FRAME_MAGIC_0;
    echo[1] = FRAME_MAGIC_1;
    put_u64_le(echo + 2, t_tx);
    uint32_t crc = esp_rom_crc32_le(0U, echo + 2, 8U);
    put_u32_le(echo + 10, crc);
    uart_write_bytes(UART_PORT, echo, ECHO_SIZE);
}

/* Ověří kompletní přijatý rámec (CRC32 -> PRNG vzor -> návaznost seq) a aktualizuje statistiky */
static void handle_frame(rx_stats_t *st)
{
    uint32_t seq = get_u32_le(st->buf + 2);
    uint16_t plen = st->payload_len;
    uint64_t t_tx = get_u64_le(st->buf + 8);
    uint32_t rtt_us = get_u32_le(st->buf + 16);

    uint32_t rx_crc = get_u32_le(st->buf + HEADER_SIZE + plen);
    uint32_t calc_crc = esp_rom_crc32_le(0U, st->buf + 2, (HEADER_SIZE - 2U) + plen);

    if (rx_crc != calc_crc) {
        portENTER_CRITICAL(&s_lock);
        st->crc_errors++;
        portEXIT_CRITICAL(&s_lock);
        return;
    }

    if (!verify_payload(seq, st->buf + HEADER_SIZE, plen)) {
        portENTER_CRITICAL(&s_lock);
        st->pattern_errors++;
        portEXIT_CRITICAL(&s_lock);
        return;
    }

    /* Každý 64. paket (~6x za sekundu) pošleme zpět krátkou Echo odpověď pro výpočet RTT */
    if ((seq & 63U) == 0U) {
        send_echo(t_tx);
    }

    portENTER_CRITICAL(&s_lock);
    /* Pokud už jsme synchronizovaní a sekvence nenavazuje (+1), došlo ke ztrátě paketu */
    if (st->synced && seq != st->last_seq + 1U) {
        st->seq_gaps++;
    }
    st->synced = true;
    st->last_seq = seq;
    st->frames_ok++;
    st->payload_bytes += plen;
    st->wire_bytes += st->expected_len;
    if (rtt_us > 0U) {
        st->last_rtt_us = rtt_us;
    }
    portEXIT_CRITICAL(&s_lock);
}

/* Stavový automat: zpracuje libovolně velký blok přijatých bajtů a hledá v něm rámce */
static void feed_bytes(rx_stats_t *st, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        uint8_t b = data[i];

        switch (st->state) {
        case STATE_SYNC_0:
            if (b == FRAME_MAGIC_0) {
                st->buf[0] = b;
                st->state = STATE_SYNC_1;
            }
            break;

        case STATE_SYNC_1:
            if (b == FRAME_MAGIC_1) {
                st->buf[1] = b;
                st->pos = 2;
                st->state = STATE_HEADER;
            } else if (b == FRAME_MAGIC_0) {
                /* Případ dvou 0xAA za sebou: druhý může být začátek nového rámce */
                st->buf[0] = b;
            } else {
                st->state = STATE_SYNC_0;
            }
            break;

        case STATE_HEADER:
            st->buf[st->pos++] = b;
            if (st->pos == HEADER_SIZE) {
                uint16_t plen = get_u16_le(st->buf + 6);
                if (plen == 0U || plen > MAX_PAYLOAD) {
                    /* Neplatná délka znamená falešnou synchronizaci – hledáme znovu */
                    st->state = STATE_SYNC_0;
                } else {
                    st->payload_len = plen;
                    st->expected_len = (size_t)OVERHEAD_SIZE + plen;
                    st->state = STATE_BODY;
                }
            }
            break;

        case STATE_BODY:
            st->buf[st->pos++] = b;
            if (st->pos == st->expected_len) {
                handle_frame(st);
                st->state = STATE_SYNC_0;
            }
            break;
        }
    }
}

/* Vyčte všechna data aktuálně čekající v RX ring bufferu v blocích po max. 1024 B */
static void drain_uart(uint8_t *chunk, size_t cap)
{
    while (1) {
        size_t avail = 0;
        if (uart_get_buffered_data_len(UART_PORT, &avail) != ESP_OK || avail == 0) {
            break;
        }
        size_t to_read = (avail > cap) ? cap : avail;
        int n = uart_read_bytes(UART_PORT, chunk, to_read, 0);
        if (n <= 0) {
            break;
        }
        feed_bytes(&s_rx, chunk, (size_t)n);
    }
}

/* Úloha přijímače (jádro 1, nejvyšší priorita): reaguje na události UART1 a parsuje data */
static void rx_task(void *arg)
{
    (void)arg;
    static uint8_t chunk[1024];
    uart_event_t evt;

    while (1) {
        if (xQueueReceive(s_uart_queue, &evt, pdMS_TO_TICKS(100)) != pdTRUE) {
            continue;
        }

        switch (evt.type) {
        case UART_DATA:
            drain_uart(chunk, sizeof(chunk));
            break;
        case UART_FIFO_OVF:
            uart_flush_input(UART_PORT);
            xQueueReset(s_uart_queue);
            portENTER_CRITICAL(&s_lock);
            s_rx.fifo_ovf++;
            portEXIT_CRITICAL(&s_lock);
            break;
        case UART_BUFFER_FULL:
            uart_flush_input(UART_PORT);
            xQueueReset(s_uart_queue);
            portENTER_CRITICAL(&s_lock);
            s_rx.buf_full++;
            portEXIT_CRITICAL(&s_lock);
            break;
        case UART_FRAME_ERR:
            portENTER_CRITICAL(&s_lock);
            s_rx.frame_err++;
            portEXIT_CRITICAL(&s_lock);
            break;
        default:
            break;
        }
    }
}

/* Úloha statistik (jádro 0): každou sekundu vypíše rychlost RX, RTT a čítače chyb */
static void stats_task(void *arg)
{
    (void)arg;
    uint64_t prev_frames = 0;
    uint64_t prev_pay = 0;
    uint64_t prev_wire = 0;
    int64_t prev_us = esp_timer_get_time();

    while (1) {
        vTaskDelay(pdMS_TO_TICKS(REPORT_MS));

        portENTER_CRITICAL(&s_lock);
        rx_stats_t cur = s_rx;
        portEXIT_CRITICAL(&s_lock);

        int64_t now_us = esp_timer_get_time();
        int64_t dt_us = now_us - prev_us;
        prev_us = now_us;

        uint64_t d_frames = cur.frames_ok - prev_frames;
        uint64_t d_pay = cur.payload_bytes - prev_pay;
        uint64_t d_wire = cur.wire_bytes - prev_wire;
        prev_frames = cur.frames_ok;
        prev_pay = cur.payload_bytes;
        prev_wire = cur.wire_bytes;

        double dt_s = (dt_us > 0) ? ((double)dt_us / 1e6) : 1.0;
        double wire_mbps = (dt_us > 0) ? (((double)d_wire * 8.0) / (double)dt_us) : 0.0;
        double pay_mbps = (dt_us > 0) ? (((double)d_pay * 8.0) / (double)dt_us) : 0.0;

        ESP_LOGI(TAG,
                 "RX: %.3f Mbps (pay %.3f Mbps, %.0f pkt/s, tot=%" PRIu64 ") | "
                 "RTT: %.3f ms | err[crc=%" PRIu64 " pat=%" PRIu64 " gap=%" PRIu64 " ovf=%" PRIu64 " full=%" PRIu64 " frm=%" PRIu64 "]",
                 wire_mbps, pay_mbps, (double)d_frames / dt_s, cur.frames_ok,
                 (double)cur.last_rtt_us / 1000.0,
                 cur.crc_errors, cur.pattern_errors, cur.seq_gaps,
                 cur.fifo_ovf, cur.buf_full, cur.frame_err);
    }
}

void app_main(void)
{
    /* Konfigurace UART1 musí přesně odpovídat vysílači (2 000 000 bps, 8N1) */
    const uart_config_t cfg = {
        .baud_rate = UART_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_APB,
    };

    ESP_ERROR_CHECK(uart_driver_install(UART_PORT, RX_BUF_SIZE, 0,
                                        EVENT_Q_SIZE, &s_uart_queue, 0));
    ESP_ERROR_CHECK(uart_param_config(UART_PORT, &cfg));
    ESP_ERROR_CHECK(uart_set_pin(UART_PORT, TX_GPIO, RX_GPIO,
                                 UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));

    /* Nastavení prahů přerušení RX FIFO (112 ze 128 B = minimum přerušení bez přetečení) */
    ESP_ERROR_CHECK(uart_set_rx_full_threshold(UART_PORT, 112));
    ESP_ERROR_CHECK(uart_set_rx_timeout(UART_PORT, 10));

    uint32_t actual_baud = 0;
    ESP_ERROR_CHECK(uart_get_baudrate(UART_PORT, &actual_baud));
    ESP_LOGI(TAG, "Monitor ready | UART%d TX=GPIO%d RX=GPIO%d | baud=%" PRIu32 " bps",
             UART_PORT, TX_GPIO, RX_GPIO, actual_baud);

    /* Příjem běží samostatně na jádru 1 s prioritou 6, výpis statistik na jádru 0 */
    xTaskCreatePinnedToCore(rx_task, "uart_rx", 4096, NULL, 6, NULL, 1);
    xTaskCreatePinnedToCore(stats_task, "stats", 4096, NULL, 5, NULL, 0);
}
