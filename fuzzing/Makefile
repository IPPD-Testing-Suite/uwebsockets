# You can select which sanitizer to use by setting this
SANITIZER ?= address
# These are set by OSS-Fuzz, we default to AddressSanitizer
CXXFLAGS ?= -DLIBUS_NO_SSL -fsanitize=$(SANITIZER),fuzzer
CFLAGS ?= -DLIBUS_NO_SSL
OUT ?= .

# These are fetched from libEpollFuzzer
WRAPPED_SYSCALLS = -Wl,--wrap=getpeername,--wrap=sendto,--wrap=send,--wrap=recv,--wrap=read,--wrap=listen,--wrap=getaddrinfo,--wrap=freeaddrinfo,--wrap=setsockopt,--wrap=fcntl,--wrap=bind,--wrap=socket,--wrap=epoll_wait,--wrap=epoll_create1,--wrap=timerfd_settime,--wrap=close,--wrap=accept4,--wrap=eventfd,--wrap=timerfd_create,--wrap=epoll_ctl,--wrap=shutdown

oss-fuzz:
	$(CXX) $(CXXFLAGS) -std=c++17 -O3 bug1_query_oob_fuzzer.cpp -o $(OUT)/bug1_query_oob_fuzzer $(LIB_FUZZING_ENGINE)
	cd bug1_query_oob_seed_corpus && zip -r $(OUT)/bug1_query_oob_fuzzer_seed_corpus.zip . && cd ..
	$(CXX) $(CXXFLAGS) -std=c++17 -O3 bug2_handshake_b64_fuzzer.cpp -o $(OUT)/bug2_handshake_b64_fuzzer $(LIB_FUZZING_ENGINE)
	cd bug2_handshake_b64_seed_corpus && zip -r $(OUT)/bug2_handshake_b64_fuzzer_seed_corpus.zip . && cd ..
	$(CXX) $(CXXFLAGS) -std=c++17 -O3 bug3_bloom_oob_fuzzer.cpp -o $(OUT)/bug3_bloom_oob_fuzzer $(LIB_FUZZING_ENGINE)
	cd bug3_bloom_oob_seed_corpus && zip -r $(OUT)/bug3_bloom_oob_fuzzer_seed_corpus.zip . && cd ..
	$(CXX) $(CXXFLAGS) -std=c++17 -O3 bug4_ext_overflow_fuzzer.cpp -o $(OUT)/bug4_ext_overflow_fuzzer $(LIB_FUZZING_ENGINE)
	cd bug4_ext_overflow_seed_corpus && zip -r $(OUT)/bug4_ext_overflow_fuzzer_seed_corpus.zip . && cd ..
	$(CXX) $(CXXFLAGS) -std=c++17 -O3 -I../uSockets/src -I. bug5_utf8_oob_fuzzer.cpp -o $(OUT)/bug5_utf8_oob_fuzzer $(LIB_FUZZING_ENGINE)
	cd bug5_utf8_oob_seed_corpus && zip -r $(OUT)/bug5_utf8_oob_fuzzer_seed_corpus.zip . && cd ..

regression_test:
	$(OUT)/bug1_query_oob_fuzzer bug1_query_oob_seed_corpus/*
	$(OUT)/bug2_handshake_b64_fuzzer bug2_handshake_b64_seed_corpus/*
	$(OUT)/bug3_bloom_oob_fuzzer bug3_bloom_oob_seed_corpus/*
	$(OUT)/bug4_ext_overflow_fuzzer bug4_ext_overflow_seed_corpus/*
	$(OUT)/bug5_utf8_oob_fuzzer bug5_utf8_oob_seed_corpus/*
