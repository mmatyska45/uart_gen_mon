#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "driver/uart.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_rom_crc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

/*
 * ============================================================================
 * UARTgen - Vysílač / Generátor provozu + měření RTT (ESP32-S3 #1)
 * ============================================================================
 * Úkol: Nepřetržitě generovat testovací datové rámce a posílat je přes UART1
 *       rychlostí 2 000 000 bps (2 Mbps) na druhé ESP32-S3.
 *       Do hlavičky vkládá časovou značku `t_tx` a poslední změřené `last_rtt_us`,
 *       na zpětné lince (GPIO 18) přijímá 14B Echo a počítá celkové RTT (v us).
 *
 * Teoretická propustnost při UART 8N1 (1 start + 8 datových + 1 stop bit = 10 bitů/B):
 *   - Max. rychlost na lince: 2 000 000 / 10 = 200 000 B/s = 1,600 Mbps datových bitů.
 *   - Jeden rámec má 20 B hlavičku + 512 B payload + 4 B CRC32 = 536 B.
 *   - Čistý datový tok (payload): 1,600 * (512 / 536) = ~1,528 Mbps (cca 373 pkt/s).
 */

/* Parametry UART linky a generovaných rámců */
#define UART_PORT       UART_NUM_1   /* UART0 je vyhrazený pro USB-UART konzoli (logy) */
#define TX_GPIO         17           /* Výstup TX -> propojit křížem na RX (GPIO 18) druhého ESP */
#define RX_GPIO         18           /* Zpětný vstup RX <- TX (GPIO 17) druhého ESP pro Echo RTT */
#define UART_BAUD       2000000      /* 2 Mbps: přesný celočíselný dělič z 80 MHz APB hodin */
#define PAYLOAD_SIZE    512U         /* Počet užitečných bajtů v jednom rámci */
#define REPORT_MS       1000         /* Interval výpisu statistiky do konzole (ms) */

/* Formát rámců na drátě (Little-Endian) */
#define FRAME_MAGIC_0   0xAAU        /* Synchronizační bajt #0 */
#define FRAME_MAGIC_1   0x55U        /* Synchronizační bajt #1 */
#define HEADER_SIZE     20U          /* 2B magic + 4B seq + 2B len + 8B t_tx + 4B last_rtt_us */
#define CRC_SIZE        4U           /* 4B CRC32 na konci rámce */
#define FRAME_SIZE      (HEADER_SIZE + PAYLOAD_SIZE + CRC_SIZE)
#define ECHO_SIZE       14U          /* 2B magic + 8B t_tx + 4B CRC32 */

static const char *TAG = "UART_TX";

/* Sdílené čítače a poslední změřené RTT chráněné spinlockem */
static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;
static uint64_t s_tx_frames;
static uint64_t s_tx_payload_bytes;
static uint64_t s_tx_wire_bytes;
static uint32_t s_last_rtt_us;

static inline void put_u16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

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

/*
 * Rychlý deterministický generátor pseudonáhodných čísel (xorshift32).
 * Přijímač si z čísla paketu `seq` odvodí stejný počáteční seed a stejným
 * algoritmem ověří, že dorazil každý bajt payloadu beze změny.
 */
static inline uint32_t xorshift32(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

/*
 * Sestaví jeden kompletní UART rámec do bufferu `buf`:
 *   [0..1]     Magic: 0xAA, 0x55 (pro nalezení začátku rámce na přijímači)
 *   [2..5]     seq (uint32_t): pořadové číslo rámce (0, 1, 2, ...)
 *   [6..7]     len (uint16_t): délka payloadu (512 B)
 *   [8..15]    t_tx (int64_t): čas odeslání v mikrosekundách (esp_timer_get_time)
 *   [16..19]   last_rtt_us (uint32_t): poslední změřené RTT (předává se i přijímači)
 *   [20..531]  payload: deterministická PRNG data vypočtená ze `seq`
 *   [532..535] CRC32: kontrolní součet přes bajty [2..531]
 */
static void build_frame(uint32_t seq, uint32_t last_rtt_us, uint8_t *buf)
{
    buf[0] = FRAME_MAGIC_0;
    buf[1] = FRAME_MAGIC_1;
    put_u32_le(buf + 2, seq);
    put_u16_le(buf + 6, (uint16_t)PAYLOAD_SIZE);
    put_u32_le(buf + 16, last_rtt_us);

    /* Xorshift nesmí mít počáteční stav 0, proto záloha na nenulovou konstantu */
    uint32_t prng = seq ^ 0xA5A55A5AU;
    if (prng == 0U) {
        prng = 0x13579BDFU;
    }

    uint8_t *payload = buf + HEADER_SIZE;
    for (size_t i = 0; i < PAYLOAD_SIZE; i += 4U) {
        put_u32_le(payload + i, xorshift32(&prng));
    }

    /* Časovou značku zapíšeme těsně před výpočtem CRC a odesláním do UART */
    put_u64_le(buf + 8, (uint64_t)esp_timer_get_time());

    uint32_t crc = esp_rom_crc32_le(0U, buf + 2, (HEADER_SIZE - 2U) + PAYLOAD_SIZE);
    put_u32_le(buf + HEADER_SIZE + PAYLOAD_SIZE, crc);
}

/* Úloha vysílače: neustále generuje rámce a zapisuje je do UART1 */
static void tx_task(void *arg)
{
    (void)arg;
    static uint8_t frame[FRAME_SIZE];
    uint32_t seq = 0;

    while (1) {
        portENTER_CRITICAL(&s_lock);
        uint32_t rtt = s_last_rtt_us;
        portEXIT_CRITICAL(&s_lock);

        build_frame(seq, rtt, frame);

        /*
         * Při tx_buffer_size = 0 funkce uart_write_bytes plní 128B hardwarové TX FIFO
         * a jakmile je plné, korektně uspí task na semaforu (až přerušení uvolní místo).
         * Tím neblokuje ostatní tasky ani IDLE (watchdog).
         */
        int written = uart_write_bytes(UART_PORT, frame, FRAME_SIZE);
        if (written == (int)FRAME_SIZE) {
            portENTER_CRITICAL(&s_lock);
            s_tx_frames++;
            s_tx_payload_bytes += PAYLOAD_SIZE;
            s_tx_wire_bytes += FRAME_SIZE;
            portEXIT_CRITICAL(&s_lock);
        }
        seq++;
    }
}

/* Zpracuje jeden bajt ze zpětného Echo rámce (14 B) a po jeho dokončení spočítá RTT */
static void feed_echo_byte(uint8_t b, uint8_t *echo, size_t *pos)
{
    if (*pos == 0U) {
        if (b == FRAME_MAGIC_0) {
            echo[(*pos)++] = b;
        }
        return;
    }

    if (*pos == 1U) {
        if (b == FRAME_MAGIC_1) {
            echo[(*pos)++] = b;
        } else if (b != FRAME_MAGIC_0) {
            *pos = 0U;
        }
        return;
    }

    echo[(*pos)++] = b;
    if (*pos == ECHO_SIZE) {
        uint32_t rx_crc = get_u32_le(echo + 10);
        uint32_t calc_crc = esp_rom_crc32_le(0U, echo + 2, 8U);
        if (rx_crc == calc_crc) {
            int64_t t_tx = (int64_t)get_u64_le(echo + 2);
            int64_t rtt = esp_timer_get_time() - t_tx;
            if (rtt >= 0 && rtt < 10000000) {
                portENTER_CRITICAL(&s_lock);
                s_last_rtt_us = (uint32_t)rtt;
                portEXIT_CRITICAL(&s_lock);
            }
        }
        *pos = 0U;
    }
}

/* Úloha na jádru 1: okamžitě přijímá 14B Echo odpovědi od přijímače a aktualizuje RTT */
static void rx_echo_task(void *arg)
{
    (void)arg;
    uint8_t echo[ECHO_SIZE];
    size_t pos = 0U;

    while (1) {
        uint8_t first = 0;
        if (uart_read_bytes(UART_PORT, &first, 1, portMAX_DELAY) != 1) {
            continue;
        }
        feed_echo_byte(first, echo, &pos);

        /* Zbytek už doručených bajtů v ring bufferu vyčteme okamžitě bez čekání */
        size_t avail = 0;
        while (uart_get_buffered_data_len(UART_PORT, &avail) == ESP_OK && avail > 0U) {
            uint8_t chunk[32];
            size_t to_read = (avail > sizeof(chunk)) ? sizeof(chunk) : avail;
            int n = uart_read_bytes(UART_PORT, chunk, to_read, 0);
            if (n <= 0) {
                break;
            }
            for (int i = 0; i < n; i++) {
                feed_echo_byte(chunk[i], echo, &pos);
            }
        }
    }
}

/* Úloha statistik: každou sekundu spočítá a vypíše přenosovou rychlost TX a RTT */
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
        uint64_t frames = s_tx_frames;
        uint64_t pay = s_tx_payload_bytes;
        uint64_t wire = s_tx_wire_bytes;
        uint32_t rtt_us = s_last_rtt_us;
        portEXIT_CRITICAL(&s_lock);

        int64_t now_us = esp_timer_get_time();
        int64_t dt_us = now_us - prev_us;
        prev_us = now_us;

        uint64_t d_frames = frames - prev_frames;
        uint64_t d_pay = pay - prev_pay;
        uint64_t d_wire = wire - prev_wire;
        prev_frames = frames;
        prev_pay = pay;
        prev_wire = wire;

        /* Převod bajtů za mikrosekundu na Mbps: (bytes * 8) / us = Mbit/s */
        double dt_s = (dt_us > 0) ? ((double)dt_us / 1e6) : 1.0;
        double wire_mbps = (dt_us > 0) ? (((double)d_wire * 8.0) / (double)dt_us) : 0.0;
        double pay_mbps = (dt_us > 0) ? (((double)d_pay * 8.0) / (double)dt_us) : 0.0;

        ESP_LOGI(TAG, "TX: %.3f Mbps (pay %.3f Mbps, %.0f pkt/s, tot=%" PRIu64 ") | RTT: %.3f ms",
                 wire_mbps, pay_mbps, (double)d_frames / dt_s, frames, (double)rtt_us / 1000.0);
    }
}

void app_main(void)
{
    /* Konfigurace UART1: 2 000 000 bps, 8 datových bitů, bez parity, 1 stop bit, bez HW řízení toku */
    const uart_config_t cfg = {
        .baud_rate = UART_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_APB,
    };

    /*
     * Instalace ovladače UART1:
     * - rx_buffer_size = 1024 (stačí pro příjem krátkých 14B Echo odpovědí)
     * - tx_buffer_size = 0 (přímé blokující FIFO přes semafor, bez busy-wait čekání)
     */
    ESP_ERROR_CHECK(uart_driver_install(UART_PORT, 1024, 0, 0, NULL, 0));
    ESP_ERROR_CHECK(uart_param_config(UART_PORT, &cfg));
    ESP_ERROR_CHECK(uart_set_pin(UART_PORT, TX_GPIO, RX_GPIO,
                                 UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));

    /* Prahová hodnota přesně na 14 B Echo rámce, aby se RTT nezkreslilo čekáním na timeout */
    ESP_ERROR_CHECK(uart_set_rx_full_threshold(UART_PORT, ECHO_SIZE));
    ESP_ERROR_CHECK(uart_set_rx_timeout(UART_PORT, 2));

    uint32_t actual_baud = 0;
    ESP_ERROR_CHECK(uart_get_baudrate(UART_PORT, &actual_baud));
    ESP_LOGI(TAG, "Generator ready | UART%d TX=GPIO%d RX=GPIO%d | baud=%" PRIu32 " bps | payload=%u B",
             UART_PORT, TX_GPIO, RX_GPIO, actual_baud, (unsigned)PAYLOAD_SIZE);

    /* Echo příjem běží samostatně na jádru 1 s prioritou 6, vysílání a výpis na jádru 0 */
    xTaskCreatePinnedToCore(rx_echo_task, "rx_echo", 4096, NULL, 6, NULL, 1);
    xTaskCreatePinnedToCore(tx_task, "uart_tx", 4096, NULL, 4, NULL, 0);
    xTaskCreatePinnedToCore(stats_task, "stats", 4096, NULL, 5, NULL, 0);
}
