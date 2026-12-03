# UPF — the PFCP user plane function over the gtp/u eBPF datapath.
#   upf    the PFCP node: associations, sessions, PDR/FAR -> datapath
#   upfd   the daemon: PFCP socket, GTP-U echo, TC attach (app/upfd.c)
set(name upf)

add_library(${name} src/upf.c)
target_include_directories(${name} PUBLIC inc)
target_link_libraries(${name} PUBLIC pfcp gtpu PRIVATE task)

add_executable(upfd app/upfd.c)
target_link_libraries(upfd PRIVATE upf net task)

add_subdirectory(test)
