.PHONY: nmfilter
nmfilter:
	rm -f nmfilter
	clang -o nmfilter -I. -mavx2 nmfilter.c
