/**
 * @file esp_ftp_client.h
 * @brief ESP-IDF FTP/FTPS Client Library using ESP-MBEDTLS
 * 
 * Features:
 * - FTP and FTPS (FTP over TLS) support
 * - Non-blocking callback-driven API
 * - Passive mode data transfer
 * - Upload and download operations
 * - Compatible with ESP-IDF's event loop
 */

#ifndef ESP_FTP_CLIENT_H
#define ESP_FTP_CLIENT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "mbedtls/ssl.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/error.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_RESPONSE_SIZE 512
/**
 * @brief FTP client error codes
 */
typedef enum {
    ESP_FTP_OK = 0,                    /**< Success */
    ESP_FTP_ERR_INVALID_ARG = -1,      /**< Invalid argument */
    ESP_FTP_ERR_NO_MEM = -2,           /**< Out of memory */
    ESP_FTP_ERR_CONNECT = -3,          /**< Connection failed */
    ESP_FTP_ERR_TLS = -4,              /**< TLS error */
    ESP_FTP_ERR_AUTH = -5,             /**< Authentication failed */
    ESP_FTP_ERR_TRANSFER = -6,         /**< Transfer error */
    ESP_FTP_ERR_TIMEOUT = -7,          /**< Timeout */
    ESP_FTP_ERR_PROTOCOL = -8,         /**< Protocol error */
    ESP_FTP_ERR_PENDING = -9,          /**< Operation pending (non-blocking) */
} esp_ftp_error_t;

/**
 * @brief FTP client states
 */
typedef enum {
    ESP_FTP_STATE_IDLE = 0,
    ESP_FTP_STATE_CONNECTING,
    ESP_FTP_STATE_TLS_HANDSHAKE,
    ESP_FTP_STATE_WAIT_GREETING,
    ESP_FTP_STATE_SEND_USER,
    ESP_FTP_STATE_WAIT_USER_RESPONSE,
    ESP_FTP_STATE_SEND_PASS,
    ESP_FTP_STATE_WAIT_PASS_RESPONSE,
    ESP_FTP_STATE_SEND_AUTH_TLS,
    ESP_FTP_STATE_WAIT_AUTH_RESPONSE,
    ESP_FTP_STATE_SEND_PBSZ,
    ESP_FTP_STATE_WAIT_PBSZ_RESPONSE,
    ESP_FTP_STATE_SEND_PROT,
    ESP_FTP_STATE_WAIT_PROT_RESPONSE,
    ESP_FTP_STATE_SEND_TYPE,
    ESP_FTP_STATE_WAIT_TYPE_RESPONSE,
    ESP_FTP_STATE_SEND_PASV,
    ESP_FTP_STATE_WAIT_PASV_RESPONSE,
    ESP_FTP_STATE_PARSE_PASV,
    ESP_FTP_STATE_CONNECTING_DATA,
    ESP_FTP_STATE_TLS_DATA_HANDSHAKE,
    ESP_FTP_STATE_SEND_RETR,
    ESP_FTP_STATE_SEND_STOR,
    ESP_FTP_STATE_WAIT_TRANSFER_START,
    ESP_FTP_STATE_TRANSFERRING,
    ESP_FTP_STATE_WAIT_TRANSFER_COMPLETE,
    ESP_FTP_STATE_SEND_QUIT,
    ESP_FTP_STATE_WAIT_QUIT_RESPONSE,
    ESP_FTP_STATE_CLOSING,
    ESP_FTP_STATE_DONE,
    ESP_FTP_STATE_ERROR,
} esp_ftp_state_t;

/**
 * @brief FTP transfer direction
 */
typedef enum {
    ESP_FTP_TRANSFER_DOWNLOAD,  /**< Download from server */
    ESP_FTP_TRANSFER_UPLOAD,    /**< Upload to server */
} esp_ftp_transfer_dir_t;

/**
 * @brief Callback function for receiving downloaded data
 * 
 * @param data Pointer to received data buffer
 * @param len Length of data
 * @param user_ctx User context pointer
 * @return Number of bytes consumed (should equal len on success)
 */
typedef size_t (*esp_ftp_recv_cb_t)(const uint8_t *data, size_t len, void *user_ctx);

/**
 * @brief Callback function for providing upload data
 * 
 * @param data Buffer to write data into
 * @param max_len Maximum length that can be written
 * @param user_ctx User context pointer
 * @return Number of bytes written (0 indicates end of upload)
 */
typedef size_t (*esp_ftp_send_cb_t)(uint8_t *data, size_t max_len, void *user_ctx);

/**
 * @brief Callback function for transfer completion
 * 
 * @param error Error code (ESP_FTP_OK on success)
 * @param user_ctx User context pointer
 */
typedef void (*esp_ftp_done_cb_t)(esp_ftp_error_t error, void *user_ctx);

/**
 * @brief FTP client configuration
 */
typedef struct {
    const char *host;              /**< FTP server hostname or IP */
    uint16_t port;                 /**< FTP server port (21 for FTP, 990 for implicit FTPS) */
    const char *username;          /**< Username for authentication */
    const char *password;          /**< Password for authentication */
    const char *remote_path;       /**< Remote file path */
    
    bool use_tls;                  /**< Enable TLS (FTPS) */
    bool implicit_tls;             /**< Use implicit TLS (connect with TLS) */
    const char *ca_cert;           /**< CA certificate for server verification (NULL to skip) */
    bool verify_server;            /**< Verify server certificate */
    
    uint32_t timeout_ms;           /**< Timeout in milliseconds (0 = default 30000) */
    size_t buffer_size;            /**< Transfer buffer size (0 = default 4096) */
} esp_ftp_config_t;

struct esp_ftp_client_t {
    // Configuration
    esp_ftp_config_t config;
    char *host_copy;
    char *username_copy;
    char *password_copy;
    char *remote_path_copy;
    char *ca_cert_copy;
    
    // State
    esp_ftp_state_t state;
    esp_ftp_error_t last_error;
    esp_ftp_transfer_dir_t transfer_dir;
    
    // Sockets
    int control_socket;
    int data_socket;
    
    // TLS contexts
    bool tls_initialized;
    mbedtls_ssl_context ssl_control;
    mbedtls_ssl_context ssl_data;
    mbedtls_ssl_config ssl_conf;
    mbedtls_x509_crt cacert;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_entropy_context entropy;
    
    // Data transfer
    uint8_t *buffer;
    size_t buffer_size;
    size_t bytes_transferred;
    
    // Response parsing
    char response[MAX_RESPONSE_SIZE];
    size_t response_len;
    int reply_code;
    
    // Data connection info
    char data_ip[16];
    uint16_t data_port;
    
    // Callbacks
    esp_ftp_recv_cb_t recv_cb;
    esp_ftp_send_cb_t send_cb;
    esp_ftp_done_cb_t done_cb;
    void *user_ctx;
    
    // Timing
    int64_t start_time;
    uint32_t timeout_ms;
};

/**
 * @brief FTP client handle
 */
typedef struct esp_ftp_client_t* esp_ftp_client_handle_t;

/**
 * @brief Create FTP client instance
 * 
 * @param config Configuration structure
 * @return Client handle or NULL on error
 */
esp_ftp_client_handle_t esp_ftp_client_create(const esp_ftp_config_t *config);

/**
 * @brief Destroy FTP client instance
 * 
 * @param client Client handle
 */
void esp_ftp_client_destroy(esp_ftp_client_handle_t client);

/**
 * @brief Start file download
 * 
 * @param client Client handle
 * @param recv_cb Callback for receiving data
 * @param done_cb Callback for completion notification
 * @param user_ctx User context passed to callbacks
 * @return ESP_FTP_OK on success
 */
esp_ftp_error_t esp_ftp_client_download(esp_ftp_client_handle_t client,
                                         esp_ftp_recv_cb_t recv_cb,
                                         esp_ftp_done_cb_t done_cb,
                                         void *user_ctx);

/**
 * @brief Start file upload
 * 
 * @param client Client handle
 * @param send_cb Callback for providing data to upload
 * @param done_cb Callback for completion notification
 * @param user_ctx User context passed to callbacks
 * @return ESP_FTP_OK on success
 */
esp_ftp_error_t esp_ftp_client_upload(esp_ftp_client_handle_t client,
                                       esp_ftp_send_cb_t send_cb,
                                       esp_ftp_done_cb_t done_cb,
                                       void *user_ctx);

/**
 * @brief Process FTP client state machine (non-blocking)
 * 
 * Call this function repeatedly in your main loop or from a task
 * 
 * @param client Client handle
 * @return ESP_FTP_OK if operation complete, ESP_FTP_ERR_PENDING if still running
 */
esp_ftp_error_t esp_ftp_client_process(esp_ftp_client_handle_t client);

/**
 * @brief Abort current operation
 * 
 * @param client Client handle
 */
void esp_ftp_client_abort(esp_ftp_client_handle_t client);

/**
 * @brief Get current state
 * 
 * @param client Client handle
 * @return Current state
 */
esp_ftp_state_t esp_ftp_client_get_state(esp_ftp_client_handle_t client);

/**
 * @brief Get last error
 * 
 * @param client Client handle
 * @return Last error code
 */
esp_ftp_error_t esp_ftp_client_get_last_error(esp_ftp_client_handle_t client);

/**
 * @brief Get transfer progress information
 * 
 * @param client Client handle
 * @param bytes_transferred Pointer to receive bytes transferred (can be NULL)
 * @return ESP_FTP_OK on success
 */
esp_ftp_error_t esp_ftp_client_get_progress(esp_ftp_client_handle_t client,
                                             size_t *bytes_transferred);

/**
 * @brief Helper: Download file using URL (blocking)
 * 
 * Format: ftp://user:pass@host:port/path
 *         ftps://user:pass@host:port/path
 * 
 * @param url FTP URL
 * @param recv_cb Callback for receiving data
 * @param user_ctx User context
 * @param timeout_ms Timeout in milliseconds
 * @return ESP_FTP_OK on success
 */
esp_ftp_error_t esp_ftp_download_url(const char *url,
                                      esp_ftp_recv_cb_t recv_cb,
                                      void *user_ctx,
                                      uint32_t timeout_ms,
                                      bool use_tls,
                                      const char *ca_cert);

/**
 * @brief Helper: Upload file using URL (blocking)
 * 
 * @param url FTP URL
 * @param send_cb Callback for providing data
 * @param user_ctx User context
 * @param timeout_ms Timeout in milliseconds
 * @return ESP_FTP_OK on success
 */
esp_ftp_error_t esp_ftp_upload_url(const char *url,
                                    esp_ftp_send_cb_t send_cb,
                                    void *user_ctx,
                                    uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* ESP_FTP_CLIENT_H */