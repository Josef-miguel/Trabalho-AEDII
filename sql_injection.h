#ifndef SQL_INJECTION_H
#define SQL_INJECTION_H

#include <winsock2.h>
#include <windows.h>

#pragma comment(lib, "ws2_32.lib")

#define BUFFER_SIZE 8192

// Declaração dos payloads
extern const char *payloads[];

// Declaração das funções
int is_success(const char *response);
int send_request(SOCKET sock, const char *payload);
int recv_response(SOCKET sock, char *resp_buf, size_t buf_size);

int exe_sql_injection(char ip[64], int porta, char usuario[64], char senha[300]);

#endif // SQL_INJECTION_H
