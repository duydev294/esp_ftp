idf_component_register(SRCS "main.c"
                    INCLUDE_DIRS "."
                    REQUIRES ftp_client esp_wifi esp_event nvs_flash mbedtls esp_netif lwip esp-tls)