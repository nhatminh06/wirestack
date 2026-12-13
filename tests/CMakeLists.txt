add_executable(test_mac_address test_mac_address.cpp)
target_link_libraries(test_mac_address PRIVATE wirestack_core)
add_test(NAME test_mac_address COMMAND test_mac_address)

add_executable(test_ethernet test_ethernet.cpp)
target_link_libraries(test_ethernet PRIVATE wirestack_core)
add_test(NAME test_ethernet COMMAND test_ethernet)

add_executable(test_tap_device test_tap_device.cpp)
target_link_libraries(test_tap_device PRIVATE wirestack_core)
add_test(NAME test_tap_device COMMAND test_tap_device)

add_executable(test_ipv4_address test_ipv4_address.cpp)
target_link_libraries(test_ipv4_address PRIVATE wirestack_core)
add_test(NAME test_ipv4_address COMMAND test_ipv4_address)

add_executable(test_arp test_arp.cpp)
target_link_libraries(test_arp PRIVATE wirestack_core)
add_test(NAME test_arp COMMAND test_arp)

add_executable(test_arp_cache test_arp_cache.cpp)
target_link_libraries(test_arp_cache PRIVATE wirestack_core)
add_test(NAME test_arp_cache COMMAND test_arp_cache)

add_executable(test_checksum test_checksum.cpp)
target_link_libraries(test_checksum PRIVATE wirestack_core)
add_test(NAME test_checksum COMMAND test_checksum)

add_executable(test_ipv4 test_ipv4.cpp)
target_link_libraries(test_ipv4 PRIVATE wirestack_core)
add_test(NAME test_ipv4 COMMAND test_ipv4)

add_executable(test_icmp test_icmp.cpp)
target_link_libraries(test_icmp PRIVATE wirestack_core)
add_test(NAME test_icmp COMMAND test_icmp)

add_executable(test_packet_path test_packet_path.cpp)
target_link_libraries(test_packet_path PRIVATE wirestack_core)
add_test(NAME test_packet_path COMMAND test_packet_path)

add_executable(test_udp test_udp.cpp)
target_link_libraries(test_udp PRIVATE wirestack_core)
add_test(NAME test_udp COMMAND test_udp)

add_executable(test_udp_endpoint test_udp_endpoint.cpp)
target_link_libraries(test_udp_endpoint PRIVATE wirestack_core)
add_test(NAME test_udp_endpoint COMMAND test_udp_endpoint)

add_executable(test_udp_packet_path test_udp_packet_path.cpp)
target_link_libraries(test_udp_packet_path PRIVATE wirestack_core)
add_test(NAME test_udp_packet_path COMMAND test_udp_packet_path)

add_executable(test_tcp test_tcp.cpp)
target_link_libraries(test_tcp PRIVATE wirestack_core)
add_test(NAME test_tcp COMMAND test_tcp)

add_executable(test_tcp_connection test_tcp_connection.cpp)
target_link_libraries(test_tcp_connection PRIVATE wirestack_core)
add_test(NAME test_tcp_connection COMMAND test_tcp_connection)

add_executable(test_tcp_handshake_path test_tcp_handshake_path.cpp)
target_link_libraries(test_tcp_handshake_path PRIVATE wirestack_core)
add_test(NAME test_tcp_handshake_path COMMAND test_tcp_handshake_path)

add_executable(test_tcp_data_path test_tcp_data_path.cpp)
target_link_libraries(test_tcp_data_path PRIVATE wirestack_core)
add_test(NAME test_tcp_data_path COMMAND test_tcp_data_path)

add_executable(test_tcp_retransmission_path test_tcp_retransmission_path.cpp)
target_link_libraries(test_tcp_retransmission_path PRIVATE wirestack_core)
add_test(NAME test_tcp_retransmission_path COMMAND test_tcp_retransmission_path)

add_executable(test_tcp_close_path test_tcp_close_path.cpp)
target_link_libraries(test_tcp_close_path PRIVATE wirestack_core)
add_test(NAME test_tcp_close_path COMMAND test_tcp_close_path)

add_executable(test_tcp_reset_path test_tcp_reset_path.cpp)
target_link_libraries(test_tcp_reset_path PRIVATE wirestack_core)
add_test(NAME test_tcp_reset_path COMMAND test_tcp_reset_path)

add_executable(test_http test_http.cpp)
target_link_libraries(test_http PRIVATE wirestack_core)
add_test(NAME test_http COMMAND test_http)

add_executable(test_http_path test_http_path.cpp)
target_link_libraries(test_http_path PRIVATE wirestack_core)
add_test(NAME test_http_path COMMAND test_http_path)

add_executable(test_tcp_segmentation_path test_tcp_segmentation_path.cpp)
target_link_libraries(test_tcp_segmentation_path PRIVATE wirestack_core)
add_test(NAME test_tcp_segmentation_path COMMAND test_tcp_segmentation_path)

add_executable(test_tcp_reassembly_path test_tcp_reassembly_path.cpp)
target_link_libraries(test_tcp_reassembly_path PRIVATE wirestack_core)
add_test(NAME test_tcp_reassembly_path COMMAND test_tcp_reassembly_path)

add_executable(test_tcp_negotiation_path test_tcp_negotiation_path.cpp)
target_link_libraries(test_tcp_negotiation_path PRIVATE wirestack_core)
add_test(NAME test_tcp_negotiation_path COMMAND test_tcp_negotiation_path)

add_executable(test_tcp_adaptive_rto_path test_tcp_adaptive_rto_path.cpp)
target_link_libraries(test_tcp_adaptive_rto_path PRIVATE wirestack_core)
add_test(NAME test_tcp_adaptive_rto_path COMMAND test_tcp_adaptive_rto_path)

add_executable(test_tcp_congestion_path test_tcp_congestion_path.cpp)
target_link_libraries(test_tcp_congestion_path PRIVATE wirestack_core)
add_test(NAME test_tcp_congestion_path COMMAND test_tcp_congestion_path)

add_executable(test_tcp_send_queue_path test_tcp_send_queue_path.cpp)
target_link_libraries(test_tcp_send_queue_path PRIVATE wirestack_core)
add_test(NAME test_tcp_send_queue_path COMMAND test_tcp_send_queue_path)

add_executable(test_tcp_persist_path test_tcp_persist_path.cpp)
target_link_libraries(test_tcp_persist_path PRIVATE wirestack_core)
add_test(NAME test_tcp_persist_path COMMAND test_tcp_persist_path)

add_executable(test_tcp_newreno_path test_tcp_newreno_path.cpp)
target_link_libraries(test_tcp_newreno_path PRIVATE wirestack_core)
add_test(NAME test_tcp_newreno_path COMMAND test_tcp_newreno_path)

add_executable(test_tcp_sack_path test_tcp_sack_path.cpp)
target_link_libraries(test_tcp_sack_path PRIVATE wirestack_core)
add_test(NAME test_tcp_sack_path COMMAND test_tcp_sack_path)

add_executable(test_tcp_active_open_path test_tcp_active_open_path.cpp)
target_link_libraries(test_tcp_active_open_path PRIVATE wirestack_core)
add_test(NAME test_tcp_active_open_path COMMAND test_tcp_active_open_path)

add_executable(test_http_client test_http_client.cpp)
target_link_libraries(test_http_client PRIVATE wirestack_core)
add_test(NAME test_http_client COMMAND test_http_client)

add_executable(test_http_client_path test_http_client_path.cpp)
target_link_libraries(test_http_client_path PRIVATE wirestack_core)
add_test(NAME test_http_client_path COMMAND test_http_client_path)

add_executable(test_runtime_options test_runtime_options.cpp)
target_link_libraries(test_runtime_options PRIVATE wirestack_core)
add_test(NAME test_runtime_options COMMAND test_runtime_options)

add_executable(test_dns test_dns.cpp)
target_link_libraries(test_dns PRIVATE wirestack_core)
add_test(NAME test_dns COMMAND test_dns)

add_executable(test_dns_path test_dns_path.cpp)
target_link_libraries(test_dns_path PRIVATE wirestack_core)
add_test(NAME test_dns_path COMMAND test_dns_path)

add_executable(test_event_loop_timers test_event_loop_timers.cpp)
target_link_libraries(test_event_loop_timers PRIVATE wirestack_core)
add_test(NAME test_event_loop_timers COMMAND test_event_loop_timers)

# This executable supplies an in-memory TAP implementation and includes the
# real runtime dispatch; the static library's Linux TAP object is not linked.
add_executable(test_runtime_security test_runtime_security.cpp)
target_link_libraries(test_runtime_security PRIVATE wirestack_core)
add_test(NAME test_runtime_security COMMAND test_runtime_security)

add_executable(test_benchmark_response test_benchmark_response.cpp)
target_link_libraries(test_benchmark_response PRIVATE wirestack_core)
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME test_benchmark_metadata
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_benchmark_metadata.py
                ${PROJECT_SOURCE_DIR}/tools/bench/bench.py $<TARGET_FILE:test_benchmark_response>)
else()
    message(WARNING "Python3 unavailable: test_benchmark_metadata is not registered; M0 qualification is incomplete")
endif()
