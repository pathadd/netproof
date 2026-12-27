#include "cnetproof.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <libproc.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/proc_info.h>
#include <unistd.h>

struct np_capture_handle {
    pcap_t *pcap;
};

static void np_copy_string(char *dst, size_t dst_len, const char *src) {
    if (dst_len == 0) return;
    if (!src) src = "";
    strncpy(dst, src, dst_len - 1);
    dst[dst_len - 1] = '\0';
}

int np_list_pids(pid_t *buffer, int max_count) {
    if (!buffer || max_count <= 0) return 0;
    int result = proc_listallpids(buffer, max_count * (int)sizeof(pid_t));
    if (result <= 0) return 0;
    // proc_listallpids returns the number of PIDs in current SDKs, but tolerate byte-count implementations.
    if (result > max_count) result = result / (int)sizeof(pid_t);
    if (result > max_count) result = max_count;
    return result;
}

int np_get_process_info(pid_t pid, uint32_t *ppid, uint32_t *uid, char *name, size_t name_len,
                        uint64_t *start_sec, uint64_t *start_usec) {
    struct proc_bsdinfo info;
    memset(&info, 0, sizeof(info));
    int written = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, (int)sizeof(info));
    if (written != (int)sizeof(info)) return -1;
    if (ppid) *ppid = info.pbi_ppid;
    if (uid) *uid = info.pbi_uid;
    if (start_sec) *start_sec = info.pbi_start_tvsec;
    if (start_usec) *start_usec = info.pbi_start_tvusec;
    if (name && name_len > 0) {
        if (info.pbi_name[0] != '\0') np_copy_string(name, name_len, info.pbi_name);
        else np_copy_string(name, name_len, info.pbi_comm);
    }
    return 0;
}

int np_get_process_path(pid_t pid, char *buffer, size_t buffer_len) {
    if (!buffer || buffer_len == 0) return -1;
    buffer[0] = '\0';
    int written = proc_pidpath(pid, buffer, (uint32_t)buffer_len);
    if (written <= 0) return -1;
    buffer[buffer_len - 1] = '\0';
    return 0;
}

static void np_fill_address(const struct in_sockinfo *ini, int local, char *out, size_t out_len,
                            int *ip_version) {
    if (ini->insi_vflag & INI_IPV4) {
        const struct in_addr *addr = local ? &ini->insi_laddr.ina_46.i46a_addr4
                                           : &ini->insi_faddr.ina_46.i46a_addr4;
        inet_ntop(AF_INET, addr, out, (socklen_t)out_len);
        *ip_version = 4;
    } else if (ini->insi_vflag & INI_IPV6) {
        const struct in6_addr *addr = local ? &ini->insi_laddr.ina_6 : &ini->insi_faddr.ina_6;
        inet_ntop(AF_INET6, addr, out, (socklen_t)out_len);
        *ip_version = 6;
    } else {
        if (out_len > 0) out[0] = '\0';
    }
}

int np_copy_sockets(pid_t pid, np_socket_info **out, int *count) {
    if (out) *out = NULL;
    if (count) *count = 0;
    if (!out || !count) return -1;

    int needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (needed <= 0) return 0;
    size_t bytes = (size_t)needed + 8 * sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc(bytes);
    if (!fds) return -1;
    int written = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, (int)bytes);
    if (written <= 0) {
        free(fds);
        return 0;
    }
    int fd_count = written / (int)sizeof(struct proc_fdinfo);
    if (fd_count <= 0) {
        free(fds);
        return 0;
    }

    np_socket_info *results = (np_socket_info *)calloc((size_t)fd_count, sizeof(np_socket_info));
    if (!results) {
        free(fds);
        return -1;
    }
    int result_count = 0;
    for (int i = 0; i < fd_count; i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo si;
        memset(&si, 0, sizeof(si));
        int got = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &si, (int)sizeof(si));
        if (got != (int)sizeof(si)) continue;
        np_socket_info *row = &results[result_count];
        row->fd = fds[i].proc_fd;
        row->family = si.psi.soi_family;
        row->type = si.psi.soi_type;
        row->protocol = si.psi.soi_protocol;
        row->tcp_state = -1;
        if ((row->family == AF_INET || row->family == AF_INET6) &&
            (si.psi.soi_kind == SOCKINFO_TCP || si.psi.soi_kind == SOCKINFO_IN)) {
            const struct in_sockinfo *ini = NULL;
            if (si.psi.soi_kind == SOCKINFO_TCP) {
                ini = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
                row->tcp_state = si.psi.soi_proto.pri_tcp.tcpsi_state;
                row->protocol = IPPROTO_TCP;
            } else {
                ini = &si.psi.soi_proto.pri_in;
                if (row->protocol == 0) row->protocol = IPPROTO_UDP;
            }
            row->local_port = ntohs((uint16_t)ini->insi_lport);
            row->remote_port = ntohs((uint16_t)ini->insi_fport);
            int version = 0;
            np_fill_address(ini, 1, row->local_address, sizeof(row->local_address), &version);
            np_fill_address(ini, 0, row->remote_address, sizeof(row->remote_address), &row->ip_version);
            row->ip_version = version;
            row->is_listener = (row->protocol == IPPROTO_TCP && row->tcp_state == TSI_S_LISTEN) ? 1 : 0;
        }
        result_count++;
    }
    free(fds);
    if (result_count == 0) {
        free(results);
        return 0;
    }
    *out = results;
    *count = result_count;
    return result_count;
}

int np_process_open_path_contains(pid_t pid, const char *substring, char *matched_path, size_t matched_len) {
    if (matched_path && matched_len > 0) matched_path[0] = '\0';
    if (pid <= 0 || !substring || !*substring) return 0;
    int needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (needed <= 0) return 0;
    size_t bytes = (size_t)needed + 8 * sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc(bytes);
    if (!fds) return -1;
    int written = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, (int)bytes);
    if (written <= 0) {
        free(fds);
        return 0;
    }
    int fd_count = written / (int)sizeof(struct proc_fdinfo);
    int found = 0;
    for (int i = 0; i < fd_count; i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_VNODE) continue;
        struct vnode_fdinfowithpath info;
        memset(&info, 0, sizeof(info));
        int got = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDVNODEPATHINFO, &info, (int)sizeof(info));
        if (got != (int)sizeof(info)) continue;
        info.pvip.vip_path[MAXPATHLEN - 1] = '\0';
        if (strstr(info.pvip.vip_path, substring) != NULL) {
            if (matched_path && matched_len > 0) np_copy_string(matched_path, matched_len, info.pvip.vip_path);
            found = 1;
            break;
        }
    }
    free(fds);
    return found;
}

char *np_copy_interface_names(void) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0 || !list) return strdup("");
    size_t capacity = 256;
    char *result = (char *)calloc(capacity, 1);
    if (!result) {
        freeifaddrs(list);
        return NULL;
    }
    size_t used = 0;
    for (struct ifaddrs *item = list; item != NULL; item = item->ifa_next) {
        if (!item->ifa_name || !(item->ifa_flags & IFF_UP)) continue;
        // Deduplicate names because getifaddrs returns one entry per address family.
        int duplicate = 0;
        size_t name_len = strlen(item->ifa_name);
        for (size_t pos = 0; pos < used;) {
            size_t end = pos;
            while (end < used && result[end] != '\n') end++;
            if (end - pos == name_len && memcmp(result + pos, item->ifa_name, name_len) == 0) {
                duplicate = 1;
                break;
            }
            pos = end + 1;
        }
        if (duplicate) continue;
        if (used + name_len + 2 > capacity) {
            capacity *= 2;
            char *grown = (char *)realloc(result, capacity);
            if (!grown) break;
            result = grown;
        }
        memcpy(result + used, item->ifa_name, name_len);
        used += name_len;
        result[used++] = '\n';
    }
    result[used] = '\0';
    freeifaddrs(list);
    return result;
}

void np_free(void *pointer) {
    free(pointer);
}

np_capture_handle *np_capture_open(const char *device, int timeout_ms, int *datalink,
                                   char *errbuf, size_t errbuf_len) {
    if (errbuf && errbuf_len > 0) errbuf[0] = '\0';
    if (!device) return NULL;
    char local_err[PCAP_ERRBUF_SIZE];
    memset(local_err, 0, sizeof(local_err));
    pcap_t *p = pcap_open_live(device, 65535, 0, timeout_ms, local_err);
    if (!p) {
        if (errbuf && errbuf_len > 0) np_copy_string(errbuf, errbuf_len, local_err);
        return NULL;
    }
    if (datalink) *datalink = pcap_datalink(p);
    np_capture_handle *handle = (np_capture_handle *)calloc(1, sizeof(np_capture_handle));
    if (!handle) {
        pcap_close(p);
        return NULL;
    }
    handle->pcap = p;
    return handle;
}

int np_capture_set_filter(np_capture_handle *handle, const char *filter,
                          char *errbuf, size_t errbuf_len) {
    if (!handle || !handle->pcap) return -1;
    if (errbuf && errbuf_len > 0) errbuf[0] = '\0';
    struct bpf_program program;
    memset(&program, 0, sizeof(program));
    if (pcap_compile(handle->pcap, &program, filter, 1, PCAP_NETMASK_UNKNOWN) != 0) {
        if (errbuf && errbuf_len > 0) np_copy_string(errbuf, errbuf_len, pcap_geterr(handle->pcap));
        return -1;
    }
    int result = pcap_setfilter(handle->pcap, &program);
    pcap_freecode(&program);
    if (result != 0 && errbuf && errbuf_len > 0)
        np_copy_string(errbuf, errbuf_len, pcap_geterr(handle->pcap));
    return result == 0 ? 0 : -1;
}

int np_capture_set_nonblock(np_capture_handle *handle, char *errbuf, size_t errbuf_len) {
    if (!handle || !handle->pcap) return -1;
    char local_err[PCAP_ERRBUF_SIZE];
    memset(local_err, 0, sizeof(local_err));
    if (pcap_setnonblock(handle->pcap, 1, local_err) != 0) {
        if (errbuf && errbuf_len > 0) np_copy_string(errbuf, errbuf_len, local_err);
        return -1;
    }
    return 0;
}

int np_capture_next(np_capture_handle *handle, np_packet_header *header, const uint8_t **data) {
    if (!handle || !handle->pcap || !header || !data) return -1;
    struct pcap_pkthdr *pkt = NULL;
    const u_char *bytes = NULL;
    int result = pcap_next_ex(handle->pcap, &pkt, &bytes);
    if (result == 1 && pkt && bytes) {
        header->seconds = (int64_t)pkt->ts.tv_sec;
        header->microseconds = (int32_t)pkt->ts.tv_usec;
        header->captured_length = pkt->caplen;
        header->original_length = pkt->len;
        *data = (const uint8_t *)bytes;
        return 1;
    }
    if (result == 0 || result == -2) return 0;
    return -1;
}

int np_capture_stats(np_capture_handle *handle, uint64_t *received, uint64_t *dropped) {
    if (!handle || !handle->pcap) return -1;
    struct pcap_stat stats;
    memset(&stats, 0, sizeof(stats));
    if (pcap_stats(handle->pcap, &stats) != 0) return -1;
    if (received) *received = (uint64_t)stats.ps_recv;
    if (dropped) *dropped = (uint64_t)stats.ps_drop;
    return 0;
}

const char *np_capture_error(np_capture_handle *handle) {
    if (!handle || !handle->pcap) return "capture handle is closed";
    return pcap_geterr(handle->pcap);
}

void np_capture_close(np_capture_handle *handle) {
    if (!handle) return;
    if (handle->pcap) pcap_close(handle->pcap);
    free(handle);
}
