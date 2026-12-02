CC = gcc
CFLAGS = -Wall -g -Ithird_party/mycustomlib/include 

LDFLAGS = -Lthird_party/mycustomlib
LDLIBS = -lmycustomlib \
		 -lm -lpthread 

VENDOR = third_party/mycustomlib/libmycustomlib.a

all: main

main: main.o $(VENDOR)
	$(CC) $(CFLAGS) $(LDFLAGS) -o main main.o $(LDLIBS)

main.o: main.c
	$(CC) $(CFLAGS) -c main.c

$(VENDOR): third_party/mycustomlib/mycustomlib.c
	$(CC) $(CFLAGS) -c -o third_party/mycustomlib/mycustomlib.o $<
	ar rcs $@ third_party/mycustomlib/mycustomlib.o

clean:
	rm -f *.o main third_party/mycustomlib/*.o $(VENDOR)

.PHONY: all clean