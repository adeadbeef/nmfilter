.PHONY: nmfilter
nmfilter:
	rm -f nmfilter
	clang -g -o nmfilter -I. -mavx2 nmfilter.c
