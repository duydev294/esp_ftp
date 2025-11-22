idf_component_register(
    SRCS "esp_ftp_client.c" "esp_ftp_url_helper.c"
    INCLUDE_DIRS "include"
    REQUIRES lwip mbedtls esp_timer
)
