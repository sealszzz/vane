/* Exercise the real TCP state machine with no later client writes or FIN. */
#include "../../src/net/tcp_worker.c"

#include <assert.h>
#include <stdio.h>

static void test_short_prefix(void) {
    uint8_t prefix[] = {0x16, 0x03, 0x03};
    struct io_buffer probe = {.data = prefix};
    for (size_t n = 0U; n < sizeof(prefix); n++) {
        probe.len = n;
        assert(classify_prefix(&probe) == PREFIX_NEED_MORE);
    }
    probe.len = sizeof(prefix);
    assert(classify_prefix(&probe) == PREFIX_TLS_LIKE);
    prefix[1] = 0x02;
    probe.len = 2U;
    assert(classify_prefix(&probe) == PREFIX_NON_TLS);
    prefix[0] = 'X';
    probe.len = 1U;
    assert(classify_prefix(&probe) == PREFIX_NON_TLS);
}

static void test_buffer_limit(void) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair) == 0);
    struct io_buffer buffer;
    buffer_init(&buffer, TCP_BUFFER_INITIAL * 2U, NULL);
    assert(buffer_reserve_tail(&buffer, TCP_BUFFER_INITIAL * 2U));
    buffer.max_cap = TCP_BUFFER_INITIAL;
    uint8_t data[TCP_BUFFER_INITIAL * 2U] = {0};
    assert(send(pair[0], data, sizeof(data), 0) == (ssize_t)sizeof(data));
    bool eof = false;
    assert(buffer_read_from_fd(&buffer, pair[1], &eof) == TCP_BUFFER_INITIAL);
    assert(buffer.len == buffer.max_cap && !eof);
    buffer_release(&buffer);
    close(pair[0]);
    close(pair[1]);
}

static void test_half_close_after_idle(void) {
    const uint64_t timeout = 120000U;
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair) == 0);
    struct tcp_connection connection = {
        .state = CONN_RELAYING, .client_fd = pair[1], .upstream_fd = -1,
        .half_close_activity_ms = vane_monotonic_ms() - timeout,
    };
    struct vane_runtime_config runtime = {.tcp_half_close_idle_timeout_ms = timeout};
    struct vane_worker_args args = {.runtime = &runtime};
    uint32_t free_id;
    struct tcp_worker worker = {
        .args = &args, .epoll_fd = -1, .capacity = 1U,
        .connections = &connection, .free_ids = &free_id,
    };
    buffer_init(&connection.c2u, TCP_BUFFER_INITIAL, NULL);
    assert(shutdown(pair[0], SHUT_WR) == 0);
    assert(connection_read(&connection, &connection.c2u, pair[1],
                            &connection.client_eof));
    assert(connection.client_eof);
    expire_connections(&worker, vane_monotonic_ms());
    assert(connection.state == CONN_RELAYING);
    expire_connections(&worker, connection.half_close_activity_ms + timeout);
    assert(connection.state == CONN_FREE);
    close(pair[0]);
}

static void test_probe_transition(bool proxy, bool tls, bool collision) {
    int backend = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in address = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    assert(backend >= 0);
    assert(bind(backend, (const struct sockaddr *)&address, sizeof(address)) == 0);
    assert(listen(backend, 1) == 0);
    socklen_t address_len = sizeof(address);
    assert(getsockname(backend, (struct sockaddr *)&address, &address_len) == 0);
    struct vane_sni_rule any = {.kind = VANE_SNI_ANY};
    struct vane_target_config targets[2] = {
        {.location_kind = VANE_LOCATION_DROP, .sni = &any, .sni_count = 1U},
        {.location_kind = VANE_LOCATION_ADDRESS, .proxy_protocol = proxy},
    };
    struct sockaddr_storage storage = {0};
    memcpy(&storage, &address, sizeof(address));
    assert(vane_addr_from_sockaddr((const struct sockaddr *)&storage,
                                   address_len, &targets[1].location));
    if (tls) {
        targets[0].location_kind = VANE_LOCATION_ADDRESS;
        targets[0].location = targets[1].location;
        targets[0].proxy_protocol = proxy;
    }
    struct vane_listener_config listener = {.targets = targets, .target_count = 2U};
    struct vane_route_table *routes = NULL;
    struct vane_error err = {0};
    assert(vane_route_table_build(&listener, &routes, &err));
    struct vane_runtime_config runtime = {
        .tcp_probe_timeout_ms = 1000U, .tcp_connect_timeout_ms = 1500U,
    };
    struct vane_worker_args args = {.runtime = &runtime, .routes = routes};
    struct tcp_connection connection = {0};
    uint32_t free_id = 0U;
    struct tcp_worker worker = {
        .args = &args, .epoll_fd = epoll_create1(EPOLL_CLOEXEC),
        .connections = &connection, .free_ids = &free_id, .free_count = 1U,
        .capacity = 1U, .connecting_limit = 1U,
        .probe_max = VANE_TLS_HANDSHAKE_MAX_SIZE,
        .probe_prefix = proxy ? TCP_PROXY_PREFIX : 0U,
        .relay_max = TCP_BUFFER_INITIAL, .u2c_max = TCP_BUFFER_INITIAL,
    };
    assert(worker.epoll_fd >= 0);
    int listener_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in bound = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    assert(listener_fd >= 0);
    assert(bind(listener_fd, (const struct sockaddr *)&bound, sizeof(bound)) == 0);
    assert(listen(listener_fd, 1) == 0);
    socklen_t bound_len = sizeof(bound);
    assert(getsockname(listener_fd, (struct sockaddr *)&bound, &bound_len) == 0);
    int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(client >= 0);
    assert(connect(client, (const struct sockaddr *)&bound, bound_len) == 0);
    socklen_t peer_len = sizeof(storage);
    int accepted = accept4(listener_fd, (struct sockaddr *)&storage, &peer_len,
                           SOCK_NONBLOCK | SOCK_CLOEXEC);
    assert(accepted >= 0);
    close(listener_fd);
    struct vane_addr peer_addr;
    assert(vane_addr_from_sockaddr((const struct sockaddr *)&storage, peer_len,
                                   &peer_addr));
    assert(allocate_connection(&worker, accepted, &peer_addr));
    uint8_t data[VANE_TLS_HANDSHAKE_MAX_SIZE + 4096U];
    memset(data, 'X', sizeof(data));
    if (tls) {
        uint8_t hello[50] = {0x16, 3, 3, 0, 45, 1, 0, 0, 41, 3, 3};
        hello[45] = 2U;
        hello[46] = 0x13U;
        hello[47] = 1U;
        hello[48] = 1U;
        memcpy(data, hello, sizeof(hello));
    } else if (collision) {
        const uint8_t prefix[] = {0x16U, 3U, 3U, 0x40U, 0U, 'X'};
        memcpy(data, prefix, sizeof(prefix));
    }
    const size_t first = collision ? 6U : sizeof(data);
    assert(send(client, data, first, 0) == (ssize_t)first);
    struct epoll_event event;
    assert(epoll_wait(worker.epoll_fd, &event, 1, 100) == 1);
    assert(token_kind(event.data.u64) == TCP_EVENT_CLIENT);
    handle_client_event(&worker, 0U, event.events);
    assert(connection.state == CONN_CONNECTING || connection.state == CONN_RELAYING);
    if (collision) {
        // The route must be selected before the claimed TLS record arrives.
        assert(send(client, data + first, sizeof(data) - first, 0) ==
               (ssize_t)(sizeof(data) - first));
    }
    size_t expected = sizeof(data) + (proxy ? 28U : 0U), received = 0U;
    int peer = -1;
    for (unsigned turn = 0U; turn < 20U && received < expected; turn++) {
        if (peer < 0) peer = accept4(backend, NULL, NULL, SOCK_NONBLOCK);
        int ready = epoll_wait(worker.epoll_fd, &event, 1, 20);
        assert(ready >= 0);
        if (ready != 0) {
            if (token_kind(event.data.u64) == TCP_EVENT_CLIENT)
                handle_client_event(&worker, 0U, event.events);
            else handle_upstream_event(&worker, 0U, event.events);
        }
        if (peer >= 0) {
            uint8_t buffer[8192];
            ssize_t n;
            while ((n = recv(peer, buffer, sizeof(buffer), 0)) > 0) {
                const size_t header = proxy ? 28U : 0U;
                assert(received + (size_t)n <= expected);
                size_t skip = received < header ? VANE_MIN(header - received, (size_t)n) : 0U;
                if ((size_t)n > skip)
                    assert(memcmp(buffer + skip, data + received + skip - header,
                                  (size_t)n - skip) == 0);
                received += (size_t)n;
            }
        }
    }
    assert(received == expected);
    close_connection(&worker, 0U);
    for (size_t i = 0; i < worker.buffer_cache.count; i++)
        free(worker.buffer_cache.blocks[i]);
    close(worker.epoll_fd);
    close(client);
    if (peer >= 0) close(peer);
    close(backend);
    vane_route_table_destroy(routes);
}


static void test_epollerr_drains_tail(bool client_failed) {
    int failed[2], surviving[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, failed) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, surviving) == 0);
    int send_buffer = 4096;
    assert(setsockopt(surviving[1], SOL_SOCKET, SO_SNDBUF, &send_buffer,
                      sizeof(send_buffer)) == 0);

    const uint8_t padding[256] = {0};
    size_t queued = 0U;
    ssize_t n;
    while ((n = send(surviving[1], padding, sizeof(padding), 0)) > 0)
        queued += (size_t)n;
    assert(queued > 0U && n < 0 && errno == EAGAIN);

    struct vane_runtime_config runtime = {.tcp_half_close_idle_timeout_ms = 60000U};
    struct vane_worker_args args = {.runtime = &runtime};
    const uint32_t interests = EPOLLIN | EPOLLRDHUP | EPOLLET;
    struct tcp_connection conn = {
        .state = CONN_RELAYING, .generation = 1U,
        .client_fd = client_failed ? failed[1] : surviving[1],
        .upstream_fd = client_failed ? surviving[1] : failed[1],
        .client_events = interests, .upstream_events = interests,
    };
    uint32_t free_id = 0U;
    struct tcp_worker worker = {
        .args = &args, .epoll_fd = epoll_create1(EPOLL_CLOEXEC), .capacity = 1U,
        .relay_max = 4U, .connections = &conn, .free_ids = &free_id,
    };
    assert(worker.epoll_fd >= 0);
    assert(epoll_add(worker.epoll_fd, conn.client_fd, interests,
                     event_token(TCP_EVENT_CLIENT, 0U, conn.generation)));
    assert(epoll_add(worker.epoll_fd, conn.upstream_fd, interests,
                     event_token(TCP_EVENT_UPSTREAM, 0U, conn.generation)));
    buffer_init(&conn.c2u, worker.relay_max, NULL);
    buffer_init(&conn.u2c, worker.relay_max, NULL);

    struct io_buffer *tail = client_failed ? &conn.c2u : &conn.u2c;
    const char payload[] = "tail-payload-preserved-across-epollerr";
    assert(buffer_reserve_tail(tail, 2U));
    memcpy(tail->data, payload, 2U);
    tail->len = 2U;
    assert(send(failed[0], payload + 2U, sizeof(payload) - 3U, 0) ==
           (ssize_t)(sizeof(payload) - 3U));
    assert(shutdown(failed[0], SHUT_WR) == 0);

    if (client_failed) handle_client_event(&worker, 0U, EPOLLERR);
    else handle_upstream_event(&worker, 0U, EPOLLERR);
    assert(conn.state == CONN_RELAYING && tail->len == worker.relay_max);
    assert((client_failed ? conn.client_fd : conn.upstream_fd) == failed[1]);

    uint8_t bytes[256];
    while (queued != 0U) {
        n = recv(surviving[0], bytes, VANE_MIN(sizeof(bytes), queued), 0);
        assert(n > 0 && memcmp(bytes, padding, (size_t)n) == 0);
        queued -= (size_t)n;
    }

    char got[sizeof(payload)] = {0};
    size_t received = 0U;
    bool saw_fin = false;
    for (unsigned turn = 0U; turn < 40U && conn.state != CONN_FREE; turn++) {
        struct epoll_event events[2];
        int count = epoll_wait(worker.epoll_fd, events, 2, 20);
        assert(count >= 0);
        for (int i = 0; i < count; i++) {
            if (token_generation(events[i].data.u64) != conn.generation) continue;
            if (token_kind(events[i].data.u64) == TCP_EVENT_CLIENT)
                handle_client_event(&worker, 0U, events[i].events);
            else handle_upstream_event(&worker, 0U, events[i].events);
        }
        if (saw_fin) continue;
        while ((n = recv(surviving[0], got + received, sizeof(got) - received, 0)) > 0) {
            received += (size_t)n;
            assert(received < sizeof(got));
        }
        if (n == 0) {
            assert(conn.state == CONN_RELAYING);
            saw_fin = true;
            // The worker stays open long enough to consume the peer's FIN,
            // even if extra input arrives after the opposite direction ends.
            assert(send(surviving[0], padding, sizeof(padding), 0) ==
                   (ssize_t)sizeof(padding));
            assert(shutdown(surviving[0], SHUT_WR) == 0);
        } else {
            assert(n < 0 && errno == EAGAIN);
        }
    }
    assert(saw_fin && received == sizeof(payload) - 1U);
    assert(memcmp(got, payload, received) == 0);
    assert(conn.state == CONN_FREE);

    close(worker.epoll_fd);
    close(failed[0]);
    close(surviving[0]);
}

static void test_probe_prefix(void) {
    struct io_buffer probe;
    buffer_init(&probe, VANE_TLS_HANDSHAKE_MAX_SIZE, NULL);
    probe.prefix = TCP_PROXY_PREFIX;
    assert(buffer_reserve_tail(&probe, 1U));
    assert(probe.off == TCP_PROXY_PREFIX && probe.cap == TCP_BUFFER_INITIAL);
    probe.len = probe.cap - probe.off;
    memset(probe.data + probe.off, 0x5a, probe.len);
    assert(buffer_reserve_tail(&probe, probe.max_cap - probe.len));
    assert(probe.off == TCP_PROXY_PREFIX);
    assert(probe.cap == probe.max_cap + TCP_PROXY_PREFIX);
    for (size_t i = 0; i < probe.len; i++)
        assert(probe.data[probe.off + i] == 0x5a);
    probe.len = probe.max_cap;
    assert(!buffer_reserve_tail(&probe, 1U));
    buffer_release(&probe);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "limit") == 0) test_buffer_limit();
    else {
        test_probe_prefix();
        test_short_prefix();
        test_probe_transition(false, false, false);
        test_probe_transition(true, false, false);
        test_probe_transition(false, true, false);
        test_probe_transition(true, true, false);
        test_probe_transition(false, false, true);
        test_buffer_limit();
        test_half_close_after_idle();
        test_epollerr_drains_tail(false);
        test_epollerr_drains_tail(true);
    }
    puts("TCP relay progress checks passed");
    return 0;
}
