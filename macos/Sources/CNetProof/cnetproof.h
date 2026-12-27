#ifndef CNETPROOF_H
#define CNETPROOF_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct np_socket_info {
    int32_t fd;
    int32_t family;
    int32_t type;
    int32_t protocol;
    int32_t tcp_state;
    int32_t ip_version;
    char local_address[64];
    char remote_address[64];
    uint16_t local_port;
    uint16_t remote_port;
    int32_t is_listener;
} np_socket_info;

typedef struct np_packet_header {
    int64_t seconds;
    int32_t microseconds;
    uint32_t captured_length;
    uint32_t original_length;
} np_packet_header;

typedef struct np_capture_handle np_capture_handle;

int np_list_pids(pid_t *buffer, int max_count);
int np_get_process_info(pid_t pid, uint32_t *ppid, uint32_t *uid, char *name, size_t name_len,
                        uint64_t *start_sec, uint64_t *start_usec);
int np_get_process_path(pid_t pid, char *buffer, size_t buffer_len);
int np_copy_sockets(pid_t pid, np_socket_info **out, int *count);
int np_process_open_path_contains(pid_t pid, const char *substring, char *matched_path, size_t matched_len);
char *np_copy_interface_names(void);
void np_free(void *pointer);

np_capture_handle *np_capture_open(const char *device, int timeout_ms, int *datalink,
                                   char *errbuf, size_t errbuf_len);
int np_capture_set_filter(np_capture_handle *handle, const char *filter,
                          char *errbuf, size_t errbuf_len);
int np_capture_set_nonblock(np_capture_handle *handle, char *errbuf, size_t errbuf_len);
int np_capture_next(np_capture_handle *handle, np_packet_header *header, const uint8_t **data);
int np_capture_stats(np_capture_handle *handle, uint64_t *received, uint64_t *dropped);
const char *np_capture_error(np_capture_handle *handle);
void np_capture_close(np_capture_handle *handle);

#ifdef __cplusplus
}
#endif

#endif
