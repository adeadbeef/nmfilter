CFLAGS := -O2 -mavx2 -Wall -Wextra -fPIE -fstack-protector-strong

nmfilter: nmfilter.c ring_buffer.c
	clang $(EXTRA_CFLAGS) $(CFLAGS) -o nmfilter -I. $^ -lpthread
