#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <netdb.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "esp_event.h"

#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/x509_crt.h"

#include "esp_ftp_client.h"

#include "cert.h"

static const char *TAG = "TLS_DEMO";

#define WIFI_SSID "Phong 701"
#define WIFI_PASS "12345678@9"
#define SERVER_HOST "your.server.com"
#define SERVER_PORT "443"   // đổi thành 21 nếu test FTPS explicit

//--------------------------------------------------
// WiFi Events
//--------------------------------------------------
static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                               int32_t event_id, void *event_data)
{
    if (event_id == WIFI_EVENT_STA_START)
    {
        esp_wifi_connect();
        ESP_LOGI(TAG, "WiFi connecting...");
    }
    else if (event_id == WIFI_EVENT_STA_DISCONNECTED)
    {
        ESP_LOGI(TAG, "WiFi disconnected, retrying...");
        esp_wifi_connect();
    }

    else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP)
    {
        ESP_LOGI(TAG, "WiFi connected");

    }

}

//--------------------------------------------------
static void wifi_init(void)
{
    nvs_flash_init();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT,
                                               ESP_EVENT_ANY_ID,
                                               &wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT,
                                               IP_EVENT_STA_GOT_IP,
                                               &wifi_event_handler, NULL));

    wifi_config_t sta_cfg = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
        },
    };

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg));
    ESP_ERROR_CHECK(esp_wifi_start());
}

static size_t download_recv_cb(const uint8_t *data, size_t len, void *user_ctx) {
    // Write data to file, flash, or process it
    printf("Received %zu bytes: ", len);
    for (size_t i = 0; i < (len < 50 ? len : 50); i++) {
        printf("%c", data[i]);
    }
    printf("%s\n", len > 50 ? "..." : "");
    
    // Return number of bytes consumed (must equal len)
    return len;
}

void example_simple_download(void) {
    ESP_LOGI(TAG, "=== Example 1: Simple Download ===");
    
    const char *url = "ftps://duy:1@172.22.208.188:21/ftp/ota/test.txt";
    
    esp_ftp_error_t err = esp_ftp_download_url(url, download_recv_cb, NULL, 30000, true, my_ca_cert);
    
    if (err == ESP_FTP_OK) {
        ESP_LOGI(TAG, "Download completed successfully");
    } else {
        ESP_LOGE(TAG, "Download failed: %d", err);
    }
}

//--------------------------------------------------
//--------------------------------------------------
void app_main(void)
{
    wifi_init();

    vTaskDelay(pdMS_TO_TICKS(5000)); // chờ WiFi
    example_simple_download();
}
