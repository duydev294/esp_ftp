/**
 * @file esp_ftp_client.c
 * @brief ESP-IDF FTP/FTPS Client Implementation
 */

#include "esp_ftp_client.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/socket.h>
#include <netdb.h>
#include <errno.h>
#include <fcntl.h>
#include "esp_log.h"
#include "esp_timer.h"


static const char *TAG = "esp_ftp_client";

#define DEFAULT_TIMEOUT_MS 30000
#define DEFAULT_BUFFER_SIZE 4096
#define MAX_COMMAND_SIZE 256

/**
 * @brief FTP client internal structure
 */


// Forward declarations
static esp_ftp_error_t process_state_machine(esp_ftp_client_handle_t client);
static esp_ftp_error_t send_command(esp_ftp_client_handle_t client, const char *cmd);
static esp_ftp_error_t recv_response(esp_ftp_client_handle_t client);
static int parse_reply_code(const char *response);
static esp_ftp_error_t parse_pasv_response(const char *response, char *ip, uint16_t *port);
static esp_ftp_error_t tls_handshake(esp_ftp_client_handle_t client, mbedtls_ssl_context *ssl, int socket_fd);
static void cleanup_client(esp_ftp_client_handle_t client);
static void set_socket_nonblocking(int fd);

/**
 * @brief Create FTP client instance
 */
esp_ftp_client_handle_t esp_ftp_client_create(const esp_ftp_config_t *config) {
    if (!config || !config->host || !config->username || !config->password || !config->remote_path) {
        ESP_LOGE(TAG, "Invalid configuration");
        return NULL;
    }
    
    esp_ftp_client_handle_t client = calloc(1, sizeof(struct esp_ftp_client_t));
    if (!client) {
        ESP_LOGE(TAG, "Failed to allocate client");
        return NULL;
    }
    
    // Copy configuration
    client->config = *config;
    client->host_copy = strdup(config->host);
    client->username_copy = strdup(config->username);
    client->password_copy = strdup(config->password);
    client->remote_path_copy = strdup(config->remote_path);
    
    if (config->ca_cert) {
        client->ca_cert_copy = strdup(config->ca_cert);
    }
    
    if (!client->host_copy || !client->username_copy || !client->password_copy || !client->remote_path_copy) {
        ESP_LOGE(TAG, "Failed to copy configuration strings");
        esp_ftp_client_destroy(client);
        return NULL;
    }
    
    // Update pointers to copied strings
    client->config.host = client->host_copy;
    client->config.username = client->username_copy;
    client->config.password = client->password_copy;
    client->config.remote_path = client->remote_path_copy;
    client->config.ca_cert = client->ca_cert_copy;
    
    // Set defaults
    client->config.port = config->port ? config->port : (config->implicit_tls ? 990 : 21);
    client->timeout_ms = config->timeout_ms ? config->timeout_ms : DEFAULT_TIMEOUT_MS;
    client->buffer_size = config->buffer_size ? config->buffer_size : DEFAULT_BUFFER_SIZE;
    
    // Allocate buffer
    client->buffer = malloc(client->buffer_size);
    if (!client->buffer) {
        ESP_LOGE(TAG, "Failed to allocate buffer");
        esp_ftp_client_destroy(client);
        return NULL;
    }
    
    // Initialize sockets
    client->control_socket = -1;
    client->data_socket = -1;
    
    // Initialize state
    client->state = ESP_FTP_STATE_IDLE;
    client->last_error = ESP_FTP_OK;
    
    ESP_LOGI(TAG, "FTP client created for %s:%d", client->config.host, client->config.port);
    
    return client;
}

/**
 * @brief Destroy FTP client instance
 */
void esp_ftp_client_destroy(esp_ftp_client_handle_t client) {
    if (!client) return;
    
    cleanup_client(client);
    
    free(client->host_copy);
    free(client->username_copy);
    free(client->password_copy);
    free(client->remote_path_copy);
    free(client->ca_cert_copy);
    free(client->buffer);
    free(client);
    
    ESP_LOGI(TAG, "FTP client destroyed");
}

/**
 * @brief Initialize TLS
 */
static esp_ftp_error_t init_tls(esp_ftp_client_handle_t client) {
    if (client->tls_initialized) {
        return ESP_FTP_OK;
    }
    
    ESP_LOGI(TAG, "Initializing TLS");
    
    mbedtls_ssl_init(&client->ssl_control);
    mbedtls_ssl_init(&client->ssl_data);
    mbedtls_ssl_config_init(&client->ssl_conf);
    mbedtls_x509_crt_init(&client->cacert);
    mbedtls_ctr_drbg_init(&client->ctr_drbg);
    mbedtls_entropy_init(&client->entropy);
    
    // Seed RNG
    const char *pers = "esp_ftp_client";
    int ret = mbedtls_ctr_drbg_seed(&client->ctr_drbg, mbedtls_entropy_func,
                                     &client->entropy, (const unsigned char *)pers,
                                     strlen(pers));
    if (ret != 0) {
        ESP_LOGE(TAG, "mbedtls_ctr_drbg_seed failed: -0x%04x", -ret);
        return ESP_FTP_ERR_TLS;
    }
    
    // Setup SSL config
    ret = mbedtls_ssl_config_defaults(&client->ssl_conf,
                                       MBEDTLS_SSL_IS_CLIENT,
                                       MBEDTLS_SSL_TRANSPORT_STREAM,
                                       MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        ESP_LOGE(TAG, "mbedtls_ssl_config_defaults failed: -0x%04x", -ret);
        return ESP_FTP_ERR_TLS;
    }
    
    // Load CA certificate if provided
    if (client->config.ca_cert && client->config.verify_server) {
        ret = mbedtls_x509_crt_parse(&client->cacert,
                                      (const unsigned char *)client->config.ca_cert,
                                      strlen(client->config.ca_cert) + 1);
        if (ret != 0) {
            ESP_LOGE(TAG, "mbedtls_x509_crt_parse failed: -0x%04x", -ret);
            return ESP_FTP_ERR_TLS;
        }
        
        mbedtls_ssl_conf_ca_chain(&client->ssl_conf, &client->cacert, NULL);
        mbedtls_ssl_conf_authmode(&client->ssl_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    } else {
        mbedtls_ssl_conf_authmode(&client->ssl_conf, MBEDTLS_SSL_VERIFY_NONE);
    }
    
    // Set RNG
    mbedtls_ssl_conf_rng(&client->ssl_conf, mbedtls_ctr_drbg_random, &client->ctr_drbg);
    
    client->tls_initialized = true;
    ESP_LOGI(TAG, "TLS initialized successfully");
    
    return ESP_FTP_OK;
}

/**
 * @brief Cleanup TLS
 */
static void cleanup_tls(esp_ftp_client_handle_t client) {
    if (!client->tls_initialized) return;
    
    mbedtls_ssl_free(&client->ssl_control);
    mbedtls_ssl_free(&client->ssl_data);
    mbedtls_ssl_config_free(&client->ssl_conf);
    mbedtls_x509_crt_free(&client->cacert);
    mbedtls_ctr_drbg_free(&client->ctr_drbg);
    mbedtls_entropy_free(&client->entropy);
    
    client->tls_initialized = false;
}

/**
 * @brief Connect to server
 */
static esp_ftp_error_t connect_to_server(esp_ftp_client_handle_t client, const char *host, uint16_t port, int *socket_fd) {
    struct addrinfo hints = {0};
    struct addrinfo *result = NULL;
    char port_str[6];
    
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    
    snprintf(port_str, sizeof(port_str), "%d", port);
    
    int err = getaddrinfo(host, port_str, &hints, &result);
    if (err != 0 || result == NULL) {
        ESP_LOGE(TAG, "getaddrinfo failed: %d", err);
        return ESP_FTP_ERR_CONNECT;
    }
    
    *socket_fd = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (*socket_fd < 0) {
        ESP_LOGE(TAG, "Failed to create socket: errno %d", errno);
        freeaddrinfo(result);
        return ESP_FTP_ERR_CONNECT;
    }
    
    // Set non-blocking
    set_socket_nonblocking(*socket_fd);
    
    // Connect
    err = connect(*socket_fd, result->ai_addr, result->ai_addrlen);
    if (err != 0 && errno != EINPROGRESS) {
        ESP_LOGE(TAG, "Connect failed: errno %d", errno);
        close(*socket_fd);
        *socket_fd = -1;
        freeaddrinfo(result);
        return ESP_FTP_ERR_CONNECT;
    }
    
    freeaddrinfo(result);
    
    // Wait for connection (non-blocking)
    if (errno == EINPROGRESS) {
        fd_set write_fds;
        struct timeval tv;
        
        FD_ZERO(&write_fds);
        FD_SET(*socket_fd, &write_fds);
        
        tv.tv_sec = client->timeout_ms / 1000;
        tv.tv_usec = (client->timeout_ms % 1000) * 1000;
        
        err = select(*socket_fd + 1, NULL, &write_fds, NULL, &tv);
        if (err <= 0) {
            ESP_LOGE(TAG, "Connection timeout or error");
            close(*socket_fd);
            *socket_fd = -1;
            return ESP_FTP_ERR_TIMEOUT;
        }
        
        // Check for errors
        int so_error;
        socklen_t len = sizeof(so_error);
        getsockopt(*socket_fd, SOL_SOCKET, SO_ERROR, &so_error, &len);
        if (so_error != 0) {
            ESP_LOGE(TAG, "Socket error after connect: %d", so_error);
            close(*socket_fd);
            *socket_fd = -1;
            return ESP_FTP_ERR_CONNECT;
        }
    }
    
    ESP_LOGI(TAG, "Connected to %s:%d", host, port);
    return ESP_FTP_OK;
}

/**
 * @brief Set socket to non-blocking mode
 */
static void set_socket_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/**
 * @brief TLS handshake (non-blocking)
 */
static esp_ftp_error_t tls_handshake(esp_ftp_client_handle_t client, mbedtls_ssl_context *ssl, int socket_fd) {
    int ret = mbedtls_ssl_handshake(ssl);
    
    if (ret == 0) {
        ESP_LOGI(TAG, "TLS handshake completed");
        return ESP_FTP_OK;
    } else if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
        return ESP_FTP_ERR_PENDING;
    } else {
        char error_buf[100];
        mbedtls_strerror(ret, error_buf, sizeof(error_buf));
        ESP_LOGE(TAG, "TLS handshake failed: -0x%04x (%s)", -ret, error_buf);
        return ESP_FTP_ERR_TLS;
    }
}

/**
 * @brief Send data (with or without TLS)
 */
static int send_data(esp_ftp_client_handle_t client, int socket_fd, mbedtls_ssl_context *ssl, 
                     const void *data, size_t len, bool use_tls) {
    if (use_tls) {
        return mbedtls_ssl_write(ssl, data, len);
    } else {
        return send(socket_fd, data, len, 0);
    }
}

/**
 * @brief Receive data (with or without TLS)
 */
static int recv_data(esp_ftp_client_handle_t client, int socket_fd, mbedtls_ssl_context *ssl,
                     void *data, size_t len, bool use_tls) {
    if (use_tls) {
        return mbedtls_ssl_read(ssl, data, len);
    } else {
        return recv(socket_fd, data, len, 0);
    }
}

/**
 * @brief Send FTP command
 */
static esp_ftp_error_t send_command(esp_ftp_client_handle_t client, const char *cmd) {
    char command[MAX_COMMAND_SIZE];
    int len = snprintf(command, sizeof(command), "%s\r\n", cmd);
    
    bool use_tls = client->config.use_tls && client->state >= ESP_FTP_STATE_SEND_TYPE;
    
    int ret = send_data(client, client->control_socket, &client->ssl_control, 
                        command, len, use_tls);
    
    if (ret < 0) {
        ESP_LOGE(TAG, "Failed to send command: %s", cmd);
        return ESP_FTP_ERR_TRANSFER;
    }
    
    ESP_LOGD(TAG, "Sent: %s", cmd);
    return ESP_FTP_OK;
}

/**
 * @brief Receive FTP response (non-blocking)
 */
static esp_ftp_error_t recv_response(esp_ftp_client_handle_t client) {
    bool use_tls = client->config.use_tls && client->state >= ESP_FTP_STATE_WAIT_TYPE_RESPONSE;
    
    int ret = recv_data(client, client->control_socket, &client->ssl_control,
                        client->response + client->response_len,
                        MAX_RESPONSE_SIZE - client->response_len - 1, use_tls);
    
    if (ret < 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE || errno == EAGAIN || errno == EWOULDBLOCK) {
            return ESP_FTP_ERR_PENDING;
        }
        ESP_LOGE(TAG, "Failed to receive response");
        return ESP_FTP_ERR_TRANSFER;
    } else if (ret == 0) {
        ESP_LOGE(TAG, "Connection closed");
        return ESP_FTP_ERR_CONNECT;
    }
    
    client->response_len += ret;
    client->response[client->response_len] = '\0';
    
    // Check if we have complete response (ends with \r\n)
    if (client->response_len >= 2 && 
        client->response[client->response_len - 2] == '\r' &&
        client->response[client->response_len - 1] == '\n') {
        
        client->reply_code = parse_reply_code(client->response);
        ESP_LOGD(TAG, "Received: %s", client->response);
        client->response_len = 0;  // Reset for next response
        return ESP_FTP_OK;
    }
    
    return ESP_FTP_ERR_PENDING;
}

/**
 * @brief Parse FTP reply code
 */
static int parse_reply_code(const char *response) {
    if (strlen(response) < 3) return 0;
    return (response[0] - '0') * 100 + (response[1] - '0') * 10 + (response[2] - '0');
}

/**
 * @brief Parse PASV response to extract IP and port
 */
static esp_ftp_error_t parse_pasv_response(const char *response, char *ip, uint16_t *port) {
    // Format: "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)"
    const char *start = strchr(response, '(');
    if (!start) {
        ESP_LOGE(TAG, "Invalid PASV response format");
        return ESP_FTP_ERR_PROTOCOL;
    }
    
    int h1, h2, h3, h4, p1, p2;
    if (sscanf(start, "(%d,%d,%d,%d,%d,%d)", &h1, &h2, &h3, &h4, &p1, &p2) != 6) {
        ESP_LOGE(TAG, "Failed to parse PASV response");
        return ESP_FTP_ERR_PROTOCOL;
    }
    
    snprintf(ip, 16, "%d.%d.%d.%d", h1, h2, h3, h4);
    *port = p1 * 256 + p2;
    
    ESP_LOGI(TAG, "PASV: %s:%d", ip, *port);
    return ESP_FTP_OK;
}

/**
 * @brief Start download
 */
esp_ftp_error_t esp_ftp_client_download(esp_ftp_client_handle_t client,
                                         esp_ftp_recv_cb_t recv_cb,
                                         esp_ftp_done_cb_t done_cb,
                                         void *user_ctx) {
    if (!client || !recv_cb) {
        return ESP_FTP_ERR_INVALID_ARG;
    }
    
    if (client->state != ESP_FTP_STATE_IDLE) {
        ESP_LOGE(TAG, "Client not idle");
        return ESP_FTP_ERR_PROTOCOL;
    }
    
    client->transfer_dir = ESP_FTP_TRANSFER_DOWNLOAD;
    client->recv_cb = recv_cb;
    client->done_cb = done_cb;
    client->user_ctx = user_ctx;
    client->bytes_transferred = 0;
    client->start_time = esp_timer_get_time();
    client->state = ESP_FTP_STATE_CONNECTING;
    
    ESP_LOGI(TAG, "Starting download: %s", client->config.remote_path);
    
    return ESP_FTP_OK;
}

/**
 * @brief Start upload
 */
esp_ftp_error_t esp_ftp_client_upload(esp_ftp_client_handle_t client,
                                       esp_ftp_send_cb_t send_cb,
                                       esp_ftp_done_cb_t done_cb,
                                       void *user_ctx) {
    if (!client || !send_cb) {
        return ESP_FTP_ERR_INVALID_ARG;
    }
    
    if (client->state != ESP_FTP_STATE_IDLE) {
        ESP_LOGE(TAG, "Client not idle");
        return ESP_FTP_ERR_PROTOCOL;
    }
    
    client->transfer_dir = ESP_FTP_TRANSFER_UPLOAD;
    client->send_cb = send_cb;
    client->done_cb = done_cb;
    client->user_ctx = user_ctx;
    client->bytes_transferred = 0;
    client->start_time = esp_timer_get_time();
    client->state = ESP_FTP_STATE_CONNECTING;
    
    ESP_LOGI(TAG, "Starting upload: %s", client->config.remote_path);
    
    return ESP_FTP_OK;
}

/**
 * @brief Process state machine
 */
esp_ftp_error_t esp_ftp_client_process(esp_ftp_client_handle_t client) {
    if (!client) {
        return ESP_FTP_ERR_INVALID_ARG;
    }
    
    // Check timeout
    int64_t elapsed = (esp_timer_get_time() - client->start_time) / 1000;
    if (elapsed > client->timeout_ms) {
        ESP_LOGE(TAG, "Operation timeout");
        client->last_error = ESP_FTP_ERR_TIMEOUT;
        client->state = ESP_FTP_STATE_ERROR;
    }
    
    return process_state_machine(client);
}

/**
 * @file esp_ftp_client.c
 * @brief FTP Client State Machine Implementation (Part 2)
 * 
 * This file continues from esp_ftp_client.c
 */

/**
 * @brief State machine processor
 */
static esp_ftp_error_t process_state_machine(esp_ftp_client_handle_t client) {
    esp_ftp_error_t err = ESP_FTP_OK;
    
    switch (client->state) {
        case ESP_FTP_STATE_IDLE:
            return ESP_FTP_OK;
            
        case ESP_FTP_STATE_CONNECTING:
            err = connect_to_server(client, client->config.host, client->config.port, &client->control_socket);
            if (err == ESP_FTP_OK) {
                if (client->config.use_tls && client->config.implicit_tls) {
                    // Implicit TLS: start handshake immediately
                    if (init_tls(client) != ESP_FTP_OK) {
                        client->state = ESP_FTP_STATE_ERROR;
                        return ESP_FTP_ERR_TLS;
                    }
                    mbedtls_ssl_setup(&client->ssl_control, &client->ssl_conf);
                    mbedtls_ssl_set_hostname(&client->ssl_control, client->config.host);
                    mbedtls_ssl_set_bio(&client->ssl_control, &client->control_socket,
                                        mbedtls_net_send, mbedtls_net_recv, NULL);
                    client->state = ESP_FTP_STATE_TLS_HANDSHAKE;
                } else {
                    client->state = ESP_FTP_STATE_WAIT_GREETING;
                }
            }
            break;
            
        case ESP_FTP_STATE_TLS_HANDSHAKE:
            err = tls_handshake(client, &client->ssl_control, client->control_socket);
            if (err == ESP_FTP_OK) {
                client->state = ESP_FTP_STATE_WAIT_GREETING;
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_WAIT_GREETING:
            err = recv_response(client);
            if (err == ESP_FTP_OK) {
                if (client->reply_code == 220) {
                    client->state = ESP_FTP_STATE_SEND_AUTH_TLS;
                } else {
                    ESP_LOGE(TAG, "Unexpected greeting: %d", client->reply_code);
                    client->state = ESP_FTP_STATE_ERROR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_SEND_USER: {
            char cmd[128];
            snprintf(cmd, sizeof(cmd), "USER %s", client->config.username);
            if (send_command(client, cmd) == ESP_FTP_OK) {
                client->state = ESP_FTP_STATE_WAIT_USER_RESPONSE;
            } else {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
        }
            
        case ESP_FTP_STATE_WAIT_USER_RESPONSE:
            err = recv_response(client);
            if (err == ESP_FTP_OK) {
                if (client->reply_code == 331) {
                    client->state = ESP_FTP_STATE_SEND_PASS;
                } else if (client->reply_code == 230) {
                    // Logged in without password
                    if (client->config.use_tls && !client->config.implicit_tls) {
                        client->state = ESP_FTP_STATE_SEND_PBSZ;
                    } else {
                        client->state = ESP_FTP_STATE_SEND_TYPE;
                    }
                } else {
                    ESP_LOGE(TAG, "USER command failed: %d", client->reply_code);
                    client->state = ESP_FTP_STATE_ERROR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_SEND_PASS: {
            char cmd[128];
            snprintf(cmd, sizeof(cmd), "PASS %s", client->config.password);
            if (send_command(client, cmd) == ESP_FTP_OK) {
                client->state = ESP_FTP_STATE_WAIT_PASS_RESPONSE;
            } else {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
        }
            
        case ESP_FTP_STATE_WAIT_PASS_RESPONSE:
            err = recv_response(client);
            if (err == ESP_FTP_OK) {
                if (client->reply_code == 230) {
                    if (client->config.use_tls && !client->config.implicit_tls) {
                        client->state = ESP_FTP_STATE_SEND_PBSZ;
                    } else {
                        client->state = ESP_FTP_STATE_SEND_TYPE;
                    }
                } else {
                    ESP_LOGE(TAG, "Login failed: %d", client->reply_code);
                    client->last_error = ESP_FTP_ERR_AUTH;
                    client->state = ESP_FTP_STATE_ERROR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_SEND_AUTH_TLS:
            if (send_command(client, "AUTH TLS") == ESP_FTP_OK) {
                client->state = ESP_FTP_STATE_WAIT_AUTH_RESPONSE;
            } else {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_WAIT_AUTH_RESPONSE:
            err = recv_response(client);
            if (err == ESP_FTP_OK) {
                if (client->reply_code == 234) {
                    // Start TLS on control connection
                    if (init_tls(client) != ESP_FTP_OK) {
                        client->state = ESP_FTP_STATE_ERROR;
                        return ESP_FTP_ERR_TLS;
                    }
                    mbedtls_ssl_setup(&client->ssl_control, &client->ssl_conf);
                    mbedtls_ssl_set_hostname(&client->ssl_control, client->config.host);
                    mbedtls_ssl_set_bio(&client->ssl_control, &client->control_socket,
                                        mbedtls_net_send, mbedtls_net_recv, NULL);
                    client->state = ESP_FTP_STATE_SEND_USER;
                } else {
                    ESP_LOGE(TAG, "AUTH TLS failed: %d", client->reply_code);
                    client->state = ESP_FTP_STATE_ERROR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_SEND_PBSZ:
            // Do TLS handshake first
            err = tls_handshake(client, &client->ssl_control, client->control_socket);
            if (err == ESP_FTP_OK) {
                if (send_command(client, "PBSZ 0") == ESP_FTP_OK) {
                    client->state = ESP_FTP_STATE_WAIT_PBSZ_RESPONSE;
                } else {
                    client->state = ESP_FTP_STATE_ERROR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_WAIT_PBSZ_RESPONSE:
            err = recv_response(client);
            if (err == ESP_FTP_OK) {
                if (client->reply_code == 200) {
                    client->state = ESP_FTP_STATE_SEND_PROT;
                } else {
                    ESP_LOGE(TAG, "PBSZ failed: %d", client->reply_code);
                    client->state = ESP_FTP_STATE_ERROR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_SEND_PROT:
            if (send_command(client, "PROT P") == ESP_FTP_OK) {
                client->state = ESP_FTP_STATE_WAIT_PROT_RESPONSE;
            } else {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_WAIT_PROT_RESPONSE:
            err = recv_response(client);
            if (err == ESP_FTP_OK) {
                if (client->reply_code == 200) {
                    client->state = ESP_FTP_STATE_SEND_TYPE;
                } else {
                    ESP_LOGE(TAG, "PROT failed: %d", client->reply_code);
                    client->state = ESP_FTP_STATE_ERROR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_SEND_TYPE:
            if (send_command(client, "TYPE I") == ESP_FTP_OK) {
                client->state = ESP_FTP_STATE_WAIT_TYPE_RESPONSE;
            } else {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_WAIT_TYPE_RESPONSE:
            err = recv_response(client);
            if (err == ESP_FTP_OK) {
                if (client->reply_code == 200) {
                    client->state = ESP_FTP_STATE_SEND_PASV;
                } else {
                    ESP_LOGE(TAG, "TYPE failed: %d", client->reply_code);
                    client->state = ESP_FTP_STATE_ERROR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_SEND_PASV:
            if (send_command(client, "PASV") == ESP_FTP_OK) {
                client->state = ESP_FTP_STATE_WAIT_PASV_RESPONSE;
            } else {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_WAIT_PASV_RESPONSE:
            err = recv_response(client);
            if (err == ESP_FTP_OK) {
                if (client->reply_code == 227) {
                    client->state = ESP_FTP_STATE_PARSE_PASV;
                } else {
                    ESP_LOGE(TAG, "PASV failed: %d", client->reply_code);
                    client->state = ESP_FTP_STATE_ERROR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_PARSE_PASV:
            if (parse_pasv_response(client->response, client->data_ip, &client->data_port) == ESP_FTP_OK) {
                client->state = ESP_FTP_STATE_CONNECTING_DATA;
            } else {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_CONNECTING_DATA:
            err = connect_to_server(client, client->data_ip, client->data_port, &client->data_socket);
            if (err == ESP_FTP_OK) {
                if (client->config.use_tls) {
                    // Setup TLS for data connection
                    mbedtls_ssl_setup(&client->ssl_data, &client->ssl_conf);
                    mbedtls_ssl_set_hostname(&client->ssl_data, client->config.host);
                    mbedtls_ssl_set_bio(&client->ssl_data, &client->data_socket,
                                        mbedtls_net_send, mbedtls_net_recv, NULL);
                    client->state = ESP_FTP_STATE_TLS_DATA_HANDSHAKE;
                } else {
                    // Send RETR or STOR command
                    if (client->transfer_dir == ESP_FTP_TRANSFER_DOWNLOAD) {
                        client->state = ESP_FTP_STATE_SEND_RETR;
                    } else {
                        client->state = ESP_FTP_STATE_SEND_STOR;
                    }
                }
            }
            break;
            
        case ESP_FTP_STATE_TLS_DATA_HANDSHAKE:
            err = tls_handshake(client, &client->ssl_data, client->data_socket);
            if (err == ESP_FTP_OK) {
                if (client->transfer_dir == ESP_FTP_TRANSFER_DOWNLOAD) {
                    client->state = ESP_FTP_STATE_SEND_RETR;
                } else {
                    client->state = ESP_FTP_STATE_SEND_STOR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_SEND_RETR: {
            char cmd[256];
            snprintf(cmd, sizeof(cmd), "RETR %s", client->config.remote_path);
            if (send_command(client, cmd) == ESP_FTP_OK) {
                client->state = ESP_FTP_STATE_WAIT_TRANSFER_START;
            } else {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
        }
            
        case ESP_FTP_STATE_SEND_STOR: {
            char cmd[256];
            snprintf(cmd, sizeof(cmd), "STOR %s", client->config.remote_path);
            if (send_command(client, cmd) == ESP_FTP_OK) {
                client->state = ESP_FTP_STATE_WAIT_TRANSFER_START;
            } else {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
        }
            
        case ESP_FTP_STATE_WAIT_TRANSFER_START:
            err = recv_response(client);
            if (err == ESP_FTP_OK) {
                if (client->reply_code == 150 || client->reply_code == 125) {
                    client->state = ESP_FTP_STATE_TRANSFERRING;
                } else {
                    ESP_LOGE(TAG, "Transfer start failed: %d", client->reply_code);
                    client->last_error = ESP_FTP_ERR_TRANSFER;
                    client->state = ESP_FTP_STATE_ERROR;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_TRANSFERRING:
            if (client->transfer_dir == ESP_FTP_TRANSFER_DOWNLOAD) {
                // Download: read from data socket
                int n = recv_data(client, client->data_socket, &client->ssl_data,
                                  client->buffer, client->buffer_size, client->config.use_tls);
                if (n > 0) {
                    size_t consumed = client->recv_cb((const uint8_t *)client->buffer, n, client->user_ctx);
                    if (consumed != (size_t)n) {
                        ESP_LOGE(TAG, "Callback didn't consume all data");
                        client->state = ESP_FTP_STATE_ERROR;
                        break;
                    }
                    client->bytes_transferred += n;
                } else if (n == 0) {
                    // Transfer complete
                    ESP_LOGI(TAG, "Download complete: %zu bytes", client->bytes_transferred);
                    close(client->data_socket);
                    client->data_socket = -1;
                    client->state = ESP_FTP_STATE_WAIT_TRANSFER_COMPLETE;
                } else {
                    if (n != MBEDTLS_ERR_SSL_WANT_READ && errno != EAGAIN && errno != EWOULDBLOCK) {
                        ESP_LOGE(TAG, "Data transfer error");
                        client->state = ESP_FTP_STATE_ERROR;
                    }
                }
            } else {
                // Upload: write to data socket
                size_t n = client->send_cb(client->buffer, client->buffer_size, client->user_ctx);
                if (n > 0) {
                    int sent = send_data(client, client->data_socket, &client->ssl_data,
                                         client->buffer, n, client->config.use_tls);
                    if (sent <= 0) {
                        ESP_LOGE(TAG, "Failed to send data");
                        client->state = ESP_FTP_STATE_ERROR;
                        break;
                    }
                    client->bytes_transferred += sent;
                } else {
                    // Upload complete
                    ESP_LOGI(TAG, "Upload complete: %zu bytes", client->bytes_transferred);
                    close(client->data_socket);
                    client->data_socket = -1;
                    client->state = ESP_FTP_STATE_WAIT_TRANSFER_COMPLETE;
                }
            }
            break;
            
        case ESP_FTP_STATE_WAIT_TRANSFER_COMPLETE:
            err = recv_response(client);
            if (err == ESP_FTP_OK) {
                if (client->reply_code == 226 || client->reply_code == 250) {
                    ESP_LOGI(TAG, "Transfer completed successfully");
                    client->state = ESP_FTP_STATE_SEND_QUIT;
                } else {
                    ESP_LOGW(TAG, "Unexpected transfer complete code: %d", client->reply_code);
                    client->state = ESP_FTP_STATE_SEND_QUIT;
                }
            } else if (err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_ERROR;
            }
            break;
            
        case ESP_FTP_STATE_SEND_QUIT:
            send_command(client, "QUIT");
            client->state = ESP_FTP_STATE_WAIT_QUIT_RESPONSE;
            break;
            
        case ESP_FTP_STATE_WAIT_QUIT_RESPONSE:
            err = recv_response(client);
            if (err == ESP_FTP_OK || err != ESP_FTP_ERR_PENDING) {
                client->state = ESP_FTP_STATE_CLOSING;
            }
            break;
            
        case ESP_FTP_STATE_CLOSING:
            cleanup_client(client);
            client->state = ESP_FTP_STATE_DONE;
            if (client->done_cb) {
                client->done_cb(ESP_FTP_OK, client->user_ctx);
            }
            return ESP_FTP_OK;
            
        case ESP_FTP_STATE_DONE:
            return ESP_FTP_OK;
            
        case ESP_FTP_STATE_ERROR:
            cleanup_client(client);
            if (client->done_cb) {
                client->done_cb(client->last_error, client->user_ctx);
            }
            client->state = ESP_FTP_STATE_IDLE;
            return client->last_error;
    }
    
    return ESP_FTP_ERR_PENDING;
}

/**
 * @brief Cleanup connections and resources
 */
static void cleanup_client(esp_ftp_client_handle_t client) {
    if (client->control_socket >= 0) {
        close(client->control_socket);
        client->control_socket = -1;
    }
    
    if (client->data_socket >= 0) {
        close(client->data_socket);
        client->data_socket = -1;
    }
    
    if (client->tls_initialized) {
        mbedtls_ssl_close_notify(&client->ssl_control);
        mbedtls_ssl_close_notify(&client->ssl_data);
    }
    
    client->response_len = 0;
    client->reply_code = 0;
}

/**
 * @brief Abort current operation
 */
void esp_ftp_client_abort(esp_ftp_client_handle_t client) {
    if (!client) return;
    
    ESP_LOGI(TAG, "Aborting FTP operation");
    cleanup_client(client);
    client->state = ESP_FTP_STATE_IDLE;
}

/**
 * @brief Get current state
 */
esp_ftp_state_t esp_ftp_client_get_state(esp_ftp_client_handle_t client) {
    return client ? client->state : ESP_FTP_STATE_IDLE;
}

/**
 * @brief Get last error
 */
esp_ftp_error_t esp_ftp_client_get_last_error(esp_ftp_client_handle_t client) {
    return client ? client->last_error : ESP_FTP_ERR_INVALID_ARG;
}

/**
 * @brief Get progress
 */
esp_ftp_error_t esp_ftp_client_get_progress(esp_ftp_client_handle_t client, size_t *bytes_transferred) {
    if (!client) return ESP_FTP_ERR_INVALID_ARG;
    
    if (bytes_transferred) {
        *bytes_transferred = client->bytes_transferred;
    }
    
    return ESP_FTP_OK;
}