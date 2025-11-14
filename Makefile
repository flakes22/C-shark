CC = gcc
CFLAGS = -Wall -Wextra -std=c99
LIBS = -lpcap

TARGET = cshark
SOURCES = main.c sniff_all.c sniff_filters.c store.c

$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCES) $(LIBS)

clean:
	rm -f $(TARGET)

.PHONY: clean