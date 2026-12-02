#include <stdio.h>
#include <curl/curl.h>

int qtdSenhas(char leituraSenha[50], int colunas, FILE **ptrArq);

void preencherMatriz(char leituraSenha[50], int colunas, FILE *arq, int quantidadeSenhas, char **senhas);

int verificarSenhas(CURL *curl, int quantidadeSenhas, int colunas, char **senhas, char ip[64], char user[64], int porta);
