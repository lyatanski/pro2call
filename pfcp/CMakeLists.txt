# PFCP — Packet Forwarding Control Protocol, TS 29.244 (Sx / N4 / N4mb).
#
# The typed message layer is generated at build time by gen/ (Go, no
# module dependencies) from the checked-in spec document
#   cd gen && go run .            # TS 29.244 V19.6.0 (j60)
#   cd gen && go run . -fetch -release <ver>   # retarget a release
find_program(GO_EXECUTABLE go REQUIRED)

set(name pfcp)
set(pfcpgen_dir ${CMAKE_CURRENT_SOURCE_DIR}/gen)
set(pfcpgen_out ${CMAKE_CURRENT_BINARY_DIR}/gen)

add_custom_command(
    OUTPUT ${pfcpgen_out}/src/pfcp_msg.c ${pfcpgen_out}/inc/pfcp_msg.h
    COMMAND ${GO_EXECUTABLE} run . -out ${pfcpgen_out}
    WORKING_DIRECTORY ${pfcpgen_dir}
    DEPENDS ${pfcpgen_dir}/extract.go ${pfcpgen_dir}/model.go
            ${pfcpgen_dir}/spec.go ${pfcpgen_dir}/main.go
            ${pfcpgen_dir}/29244-j60.docx
            ${pfcpgen_dir}/templates/pfcp_msg_h.tmpl
            ${pfcpgen_dir}/templates/pfcp_msg_c.tmpl
    COMMENT "pfcpgen: generating pfcp message layer"
    VERBATIM)

add_library(${name} src/pfcp.c src/pfcp_ie.c ${pfcpgen_out}/src/pfcp_msg.c)
target_include_directories(${name} PUBLIC ${pfcpgen_out}/inc inc)
target_link_libraries(${name} PUBLIC task)  # tlv.h + endian.h

add_subdirectory(test)
