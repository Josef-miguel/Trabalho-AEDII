/*
 * portscan.c - implementacao do modulo de varredura de portas
 *
 * Conceitos da disciplina aplicados neste arquivo:
 *   - Ponteiros: parametros char *, int *, ResultadoScan *, uso de enderecos
 *     com &, acesso a membros via ->.
 *   - Estruturas heterogeneas: ResultadoScan (ver portscan.h) e
 *     sockaddr_in (da biblioteca de rede), passadas por referencia.
 *   - Estruturas homogeneas (vetores): res->portas_abertas, varrido com laco.
 *   - Strings: snprintf, strlen (indiretamente), comparacao de enderecos IP.
 *   - Funcoes: todo o modulo e dividido em funcoes pequenas, cada uma com
 *     uma unica responsabilidade (modularizacao pedida no enunciado).
 *   - Validacao e mensagens de erro: toda entrada invalida gera uma
 *     mensagem explicativa antes de a funcao retornar.
*/

#include <stdio.h>
#include <string.h>
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include "port_scan.h"

/* Variavel global interna (visivel so neste arquivo, por causa de
 * "static") que guarda a ultima mensagem de erro. E um vetor de char,
 * ou seja, uma string de tamanho fixo. */
static char erro_msg[128] = "";

/* funcoes auxiliares internas (uso apenas dentro deste arquivo) */

/* Grava uma mensagem de erro na variavel global, de forma seguro quanto
 * a estouro de buffer (snprintf nunca escreve alem do tamanho informado). */
static void definir_erro(const char *mensagem)
{
    snprintf(erro_msg, sizeof erro_msg, "%s", mensagem);
}

const char *portscan_erro_msg(void)
{
    return erro_msg;
}

/* inicializacao e encerramento da biblioteca de rede  */

int portscan_iniciar(void)
{
    WSADATA dados_winsock;

    /* WSAStartup prepara a biblioteca de sockets do Windows. Se falhar,
     * nenhuma outra funcao de rede deste arquivo pode ser usada. */
    if (WSAStartup(MAKEWORD(2, 2), &dados_winsock) != 0) {
        definir_erro("falha ao iniciar a biblioteca de rede do Windows (WSAStartup)");
        return 0;
    }
    return 1;
}

void portscan_encerrar(void)
{
    /* Libera os recursos reservados por WSAStartup. Equivale a fechar um
     * arquivo que foi aberto: todo recurso aberto precisa ser liberado. */
    WSACleanup();
}

/* ---------- validacao de entrada ---------- */

int portscan_ip_e_privado(const char *ip)
{
    struct in_addr endereco;     /* estrutura da biblioteca de rede que guarda um IPv4 em binario */
    unsigned char *octeto;       /* ponteiro para os 4 bytes (octetos) do IP */

    if (ip == NULL)
        return 0;

    /* inet_pton converte o texto do IP (ex.: "192.168.0.1") para binario.
     * Se a conversao falhar, o texto nao era um IPv4 valido. */
    if (inet_pton(AF_INET, ip, &endereco) != 1)
        return 0;

    /* &endereco.s_addr e o ENDERECO do campo que guarda o IP em binario;
     * convertendo esse ponteiro para "unsigned char *", conseguimos
     * acessar cada um dos 4 bytes (octetos) separadamente. */
    octeto = (unsigned char *)&endereco.s_addr;

    if (octeto[0] == 127)                                   return 1; /* 127.0.0.0/8   - loopback   */
    if (octeto[0] == 10)                                     return 1; /* 10.0.0.0/8    - rede privada */
    if (octeto[0] == 192 && octeto[1] == 168)                return 1; /* 192.168.0.0/16 - rede privada */
    if (octeto[0] == 172 && octeto[1] >= 16 && octeto[1] <= 31) return 1; /* 172.16.0.0/12 - rede privada */

    return 0;                                               /* qualquer outro IP: nao autorizado */
}

/* ---------- varredura de uma unica porta ---------- */

/* Tenta abrir uma conexao TCP com ip:porta, sem travar o programa caso a
 * porta nao responda (uso de socket nao bloqueante + select para impor
 * um tempo maximo de espera, o "timeout").
 * Retorna 1 se a porta respondeu (esta aberta), 0 caso contrario. */
static int sondar_porta(const char *ip, int porta, int timeout_ms)
{
    SOCKET sock;
    struct sockaddr_in endereco_destino;
    u_long modo_nao_bloqueante = 1;
    int resultado_conexao;
    fd_set conjunto_de_espera;
    struct timeval tempo_limite;
    int codigo_erro_socket;
    int tamanho_codigo_erro = sizeof codigo_erro_socket;

    sock = socket(AF_INET, SOCK_STREAM, 0);   /* cria um soquete TCP */
    if (sock == INVALID_SOCKET)
        return 0;

    memset(&endereco_destino, 0, sizeof endereco_destino);
    endereco_destino.sin_family = AF_INET;
    endereco_destino.sin_port = htons((unsigned short)porta);
    inet_pton(AF_INET, ip, &endereco_destino.sin_addr);

    /* Torna o soquete nao bloqueante, para o programa nao travar
     * esperando indefinidamente por uma resposta que pode nao vir. */
    ioctlsocket(sock, FIONBIO, &modo_nao_bloqueante);

    resultado_conexao = connect(sock, (struct sockaddr *)&endereco_destino,
                                sizeof endereco_destino);
    if (resultado_conexao == 0) {              /* conectou imediatamente: porta aberta */
        closesocket(sock);
        return 1;
    }
    if (WSAGetLastError() != WSAEWOULDBLOCK) { /* erro definitivo: porta fechada/recusada */
        closesocket(sock);
        return 0;
    }

    /* A conexao ainda esta em andamento: espera-se ate timeout_ms
     * milissegundos por uma resposta, usando select(). */
    FD_ZERO(&conjunto_de_espera);
    FD_SET(sock, &conjunto_de_espera);
    tempo_limite.tv_sec  = timeout_ms / 1000;
    tempo_limite.tv_usec = (timeout_ms % 1000) * 1000;

    resultado_conexao = select(0, NULL, &conjunto_de_espera, NULL, &tempo_limite);
    if (resultado_conexao <= 0) {               /* estourou o tempo: considera fechada */
        closesocket(sock);
        return 0;
    }

    /* Verifica se a conexao realmente foi concluida com sucesso (0) ou
     * se terminou com algum erro de rede. */
    getsockopt(sock, SOL_SOCKET, SO_ERROR,
               (char *)&codigo_erro_socket, &tamanho_codigo_erro);
    closesocket(sock);

    return codigo_erro_socket == 0;
}

/* ---------- varredura da faixa completa ---------- */

int portscan_varrer(const char *ip, int porta_ini, int porta_fim,
    int timeout_ms, ResultadoScan *res)
{
    int porta;   /* variavel de controle do laco: percorre cada porta da faixa */

    if (res == NULL)
        return 0;

    /* memset zera toda a estrutura (equivalente a inicializar cada campo
     * manualmente), para nao deixar lixo de memoria em nenhum campo. */
    memset(res, 0, sizeof *res);

    /* --- validacao dos parametros de entrada (mensagens de erro obrigatorias) --- */
    if (ip == NULL || porta_ini < 1 || porta_fim > PORTSCAN_MAX_PORTAS || porta_ini > porta_fim) {
        definir_erro("parametros invalidos: confira o IP e a faixa de portas (1 a 65535)");
        res->erro = 1;
        return 0;
    }
    if (!portscan_ip_e_privado(ip)) {
        definir_erro("o IP informado nao e de rede privada (use 192.168.x.x, "
                     "10.x.x.x, 172.16-31.x.x ou 127.0.0.1)");
        res->erro = 1;
        return 0;
    }
    if (timeout_ms <= 0)
        timeout_ms = 300;   /* valor padrao, caso o chamador informe algo invalido */

    /* Copia o IP (string) para dentro da estrutura de resultado. */
    snprintf(res->ip, sizeof res->ip, "%s", ip);

    /* Laco principal: percorre cada porta da faixa (uso de estrutura de
     * controle "for" e de vetor dentro da estrutura heterogenea). */
    for (porta = porta_ini; porta <= porta_fim; porta++) {
        res->portas_sondadas++;
        if (sondar_porta(ip, porta, timeout_ms) &&
            res->qtd_abertas < PORTSCAN_MAX_PORTAS) {
            res->portas_abertas[res->qtd_abertas] = porta;
            res->qtd_abertas++;
        }
    }

    return 1;
}

/* ---------- exibicao do resultado ---------- */

void portscan_exibir_resultado(const ResultadoScan *res)
{
    int i;   /* indice usado para percorrer o vetor de portas encontradas */

    if (res == NULL)
        return;

    printf("\nResultado da varredura em %s\n", res->ip);
    printf("Portas sondadas: %d\n", res->portas_sondadas);

    if (res->qtd_abertas == 0) {
        printf("Nenhuma porta aberta foi encontrada.\n");
        return;
    }

    printf("Portas abertas encontradas (%d):\n", res->qtd_abertas);
    for (i = 0; i < res->qtd_abertas; i++)
        printf("  - porta %d\n", res->portas_abertas[i]);
}

int exe_port_scan(const char *ip, int porta_inicial, int porta_final)
{
    ResultadoScan resultado;   /* estrutura heterogenea que recebera o resultado da varredura */

    /* Inicializa a biblioteca de rede do Windows. Se falhar, o programa
     * nao tem como continuar e encerra com mensagem de erro. */
    if (!portscan_iniciar()) {
        fprintf(stderr, "Erro: %s\n", portscan_erro_msg());
        return 1;
    }

    printf("Varrendo %s, portas %d a %d, timeout de %d ms por porta...\n",
           ip, porta_inicial, porta_final, 100);

    /* Chamada da funcao principal do modulo, passando a estrutura de
     * resultado POR REFERENCIA (&resultado), para que portscan_varrer
     * possa preencher seus campos diretamente. */
    if (!portscan_varrer(ip, porta_inicial, porta_final, 100, &resultado)) {
        fprintf(stderr, "Erro: %s\n", portscan_erro_msg());
        portscan_encerrar();
        return 1;
    }

    portscan_exibir_resultado(&resultado);

    /* Libera os recursos de rede reservados no inicio do programa. */
    portscan_encerrar();
    return 0;
}
