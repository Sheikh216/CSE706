CC = gcc
CFLAGS = -Wall -pthread -I/opt/homebrew/opt/openssl/include
LDFLAGS = -pthread -lm -L/opt/homebrew/opt/openssl/lib -lssl -lcrypto
TARGET = crypto_parallel

# Object files
OBJS = main_menu.o cipher.o cipher_seq.o aes.o aes_seq.o aes_benchmark.o rsa.o rsa_seq.o rsa_benchmark.o

# Default target
all: $(TARGET)

# Link all object files
$(TARGET): $(OBJS)
	$(CC) -o $(TARGET) $(OBJS) $(LDFLAGS)

# Compile each source file
main_menu.o: main_menu.c
	$(CC) -c main_menu.c $(CFLAGS)

cipher.o: cipher.c cipher.h
	$(CC) -c cipher.c $(CFLAGS)

cipher_seq.o: cipher_seq.c cipher_seq.h
	$(CC) -c cipher_seq.c $(CFLAGS)

aes.o: aes.c aes.h
	$(CC) -c aes.c $(CFLAGS)

aes_seq.o: aes_seq.c aes_seq.h
	$(CC) -c aes_seq.c $(CFLAGS)

rsa.o: rsa.c rsa.h
	$(CC) -c rsa.c $(CFLAGS)

rsa_seq.o: rsa_seq.c rsa_seq.h
	$(CC) -c rsa_seq.c $(CFLAGS)

rsa_benchmark.o: rsa_benchmark.c rsa.h rsa_seq.h
	$(CC) -c rsa_benchmark.c $(CFLAGS)

aes_benchmark.o: aes_benchmark.c aes.h aes_seq.h
	$(CC) -c aes_benchmark.c $(CFLAGS)
# Clean build files
clean:
	rm -f *.o $(TARGET)

# Run the program
run: $(TARGET)
	./$(TARGET)

.PHONY: all clean run