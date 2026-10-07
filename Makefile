.PHONY: nmfilter
nmfilter:
	rm -f nmfilter
	clang -g -O2 -Wall -Wextra -o nmfilter -I. -mavx2 nmfilter.c ring_buffer.c -lpthread
