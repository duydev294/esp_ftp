/**
 * @file esp_ftp_url_helper.c
 * @brief URL parsing and blocking helper functions
 */

#include "esp_ftp_client.h"
#include <string.h>
#include <stdlib.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "ftp_url_helper";

/**
 * @brief Parse FTP URL
 * 
 * Format: ftp://user:pass@host:port/path
 *         ftps://user:pass@host:port/path
 */
static esp_ftp_error_t parse_ftp_url(const char *url, esp_ftp_config_t *config) {
    if (!url || !config) {
        return ESP_FTP_ERR_INVALID_ARG;
    }
    
    memset(config, 0, sizeof(esp_ftp_config_t));
    
    // Check protocol
    if (strncmp(url, "ftps://", 7) == 0) {
        config->use_tls = true;
        config->implicit_tls = false;
        url += 7;
    } else if (strncmp(url, "ftp://", 6) == 0) {
        config->use_tls = false;
        url += 6;
    } else {
        ESP_LOGE(TAG, "Invalid URL scheme");
        return ESP_FTP_ERR_INVALID_ARG;
    }
    
    // Parse user:pass@host:port/path
    char *url_copy = strdup(url);
    if (!url_copy) {
        return ESP_FTP_ERR_NO_MEM;
    }
    
    char *saveptr;
    char *auth_host = url_copy;
    char *path = strchr(url_copy, '/');
    
    if (path) {
        *path = '\0';
        path++;
        config->remote_path = strdup(path);
    } else {
        config->remote_path = strdup("");
    }
    
    // Split auth and host
    char *at = strchr(auth_host, '@');
    if (at) {
        *at = '\0';
        char *auth = auth_host;
        char *host_port = at + 1;
        
        // Parse user:pass
        char *colon = strchr(auth, ':');
        if (colon) {
            *colon = '\0';
            config->username = strdup(auth);
            config->password = strdup(colon + 1);
        } else {
            config->username = strdup(auth);
            config->password = strdup("");
        }
        
        auth_host = host_port;
    } else {
        config->username = strdup("anonymous");
        config->password = strdup("anonymous@");
    }
    
    // Parse host:port
    char *colon = strchr(auth_host, ':');
    if (colon) {
        *colon = '\0';
        config->host = strdup(auth_host);
        config->port = atoi(colon + 1);
    } else {
        config->host = strdup(auth_host);
        config->port = config->use_tls ? 990 : 21;
    }
    
    free(url_copy);
    
    if (!config->host || !config->username || !config->password || !config->remote_path) {
        return ESP_FTP_ERR_NO_MEM;
    }
    
    ESP_LOGI(TAG, "Parsed URL: %s@%s:%d/%s", 
             config->username, config->host, config->port, config->remote_path);
    
    return ESP_FTP_OK;
}

/**
 * @brief Free config allocated by parse_ftp_url
 */
static void free_ftp_config(esp_ftp_config_t *config) {
    if (!config) return;
    
    free((void*)config->host);
    free((void*)config->username);
    free((void*)config->password);
    free((void*)config->remote_path);
    
    memset(config, 0, sizeof(esp_ftp_config_t));
}

/**
 * @brief Context for blocking operations
 */
typedef struct {
    esp_ftp_client_handle_t client;
    esp_ftp_error_t result;
    bool done;
    esp_ftp_recv_cb_t user_recv_cb;
    esp_ftp_send_cb_t user_send_cb;
    void *user_ctx;
} blocking_ctx_t;

/**
 * @brief Done callback for blocking operations
 */
static void blocking_done_cb(esp_ftp_error_t error, void *user_ctx) {
    blocking_ctx_t *ctx = (blocking_ctx_t *)user_ctx;
    ctx->result = error;
    ctx->done = true;
}

/**
 * @brief Wrapper recv callback
 */
static size_t blocking_recv_cb(const uint8_t *data, size_t len, void *user_ctx) {
    blocking_ctx_t *ctx = (blocking_ctx_t *)user_ctx;
    return ctx->user_recv_cb(data, len, ctx->user_ctx);
}

/**
 * @brief Wrapper send callback
 */
static size_t blocking_send_cb(uint8_t *data, size_t max_len, void *user_ctx) {
    blocking_ctx_t *ctx = (blocking_ctx_t *)user_ctx;
    return ctx->user_send_cb(data, max_len, ctx->user_ctx);
}

/**
 * @brief Download file using URL (blocking)
 */
esp_ftp_error_t esp_ftp_download_url(const char *url,
                                      esp_ftp_recv_cb_t recv_cb,
                                      void *user_ctx,
                                      uint32_t timeout_ms,
                                      bool use_tls,
                                      const char *ca_cert) {
    if (!url || !recv_cb) {
        return ESP_FTP_ERR_INVALID_ARG;
    }
    
    // Parse URL
    esp_ftp_config_t config;
    esp_ftp_error_t err = parse_ftp_url(url, &config);
    if (err != ESP_FTP_OK) {
        return err;
    }
    
    if (timeout_ms > 0) {
        config.timeout_ms = timeout_ms;
    }
    
    if (use_tls) {
        config.use_tls = true;
        config.ca_cert = ca_cert;
    } else {
        config.use_tls = false;
        config.ca_cert = NULL;
    }
    
    // Create client
    esp_ftp_client_handle_t client = esp_ftp_client_create(&config);
    free_ftp_config(&config);
    
    if (!client) {
        return ESP_FTP_ERR_NO_MEM;
    }
    
    // Setup blocking context
    blocking_ctx_t ctx = {
        .client = client,
        .result = ESP_FTP_ERR_TRANSFER,
        .done = false,
        .user_recv_cb = recv_cb,
        .user_ctx = user_ctx
    };
    
    // Start download
    err = esp_ftp_client_download(client, blocking_recv_cb, blocking_done_cb, &ctx);
    if (err != ESP_FTP_OK) {
        esp_ftp_client_destroy(client);
        return err;
    }
    
    // Process until done
    while (!ctx.done) {
        esp_ftp_error_t process_err = esp_ftp_client_process(client);
        if (process_err != ESP_FTP_ERR_PENDING && process_err != ESP_FTP_OK) {
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    
    err = ctx.result;
    esp_ftp_client_destroy(client);
    
    return err;
}

/**
 * @brief Upload file using URL (blocking)
 */
esp_ftp_error_t esp_ftp_upload_url(const char *url,
                                    esp_ftp_send_cb_t send_cb,
                                    void *user_ctx,
                                    uint32_t timeout_ms) {
    if (!url || !send_cb) {
        return ESP_FTP_ERR_INVALID_ARG;
    }
    
    // Parse URL
    esp_ftp_config_t config;
    esp_ftp_error_t err = parse_ftp_url(url, &config);
    if (err != ESP_FTP_OK) {
        return err;
    }
    
    if (timeout_ms > 0) {
        config.timeout_ms = timeout_ms;
    }
    
    // Create client
    esp_ftp_client_handle_t client = esp_ftp_client_create(&config);
    free_ftp_config(&config);
    
    if (!client) {
        return ESP_FTP_ERR_NO_MEM;
    }
    
    // Setup blocking context
    blocking_ctx_t ctx = {
        .client = client,
        .result = ESP_FTP_ERR_TRANSFER,
        .done = false,
        .user_send_cb = send_cb,
        .user_ctx = user_ctx
    };
    
    // Start upload
    err = esp_ftp_client_upload(client, blocking_send_cb, blocking_done_cb, &ctx);
    if (err != ESP_FTP_OK) {
        esp_ftp_client_destroy(client);
        return err;
    }
    
    // Process until done
    while (!ctx.done) {
        esp_ftp_error_t process_err = esp_ftp_client_process(client);
        if (process_err != ESP_FTP_ERR_PENDING && process_err != ESP_FTP_OK) {
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    
    err = ctx.result;
    esp_ftp_client_destroy(client);
    
    return err;
}