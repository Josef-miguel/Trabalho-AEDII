#ifndef PORTSCAN_H
#define PORTSCAN_H

/*
 * portscan.h - cabecalho do modulo de varredura de portas (port scanner)
 *
 *
 * USO PERMITIDO: este scanner so varre enderecos de rede PRIVADA
 * (192.168.x.x, 10.x.x.x, 172.16.x.x a 172.31.x.x ou 127.0.0.1), ou seja,
 * a propria rede local do usuario. Qualquer outro endereco e recusado de
 * proposito por rs_ip_e_privado().
 */

/* Numero maximo de portas TCP possiveis (1 a 65535). Usado para dimensionar
 * o vetor de portas encontradas dentro da estrutura ResultadoScan. */
#define PORTSCAN_MAX_PORTAS 65535

/* ----------------------------------------------------------------------
 * Estrutura heterogenea: agrupa campos de tipos diferentes (char, int e
 * um vetor de int) que juntos descrevem o resultado de uma varredura.
 * ---------------------------------------------------------------------- */
typedef struct {
    char ip[46];                               /* IP varrido, como texto (string) */
    int  portas_abertas[PORTSCAN_MAX_PORTAS];   /* vetor (estrutura homogenea): portas encontradas abertas */
    int  qtd_abertas;                           /* quantas posicoes de portas_abertas estao em uso */
    int  portas_sondadas;                       /* quantas portas foram testadas no total */
    int  erro;                                  /* 1 se a varredura nao pode ser executada; 0 caso contrario */
} ResultadoScan;

/* ----------------------------------------------------------------------
 * Ciclo de vida da biblioteca de rede do Windows (Winsock).
 * Deve-se chamar portscan_iniciar() uma unica vez no inicio do programa
 * e portscan_encerrar() uma unica vez no final, para liberar os recursos
 * que o sistema operacional reservou (equivalente a abrir/fechar um
 * arquivo: todo recurso aberto precisa ser fechado).
 * ---------------------------------------------------------------------- */

/* Inicializa a Winsock. Retorna 1 em sucesso, 0 em erro (ver portscan_erro_msg). */
int  portscan_iniciar(void);

/* Encerra a Winsock. Deve ser chamada mesmo se portscan_iniciar() falhar. */
void portscan_encerrar(void);

/* ----------------------------------------------------------------------
 * Validacao de entrada (exigida pelo trabalho: toda entrada do usuario
 * deve ser validada antes de ser usada).
 * ---------------------------------------------------------------------- */

/* Retorna 1 se "ip" for um IPv4 valido de rede privada (RFC 1918) ou
 * loopback (127.0.0.1); retorna 0 para qualquer outro endereco
 * (incluindo IPs publicos e textos que nao sao IPs). */
int  portscan_ip_e_privado(const char *ip);

/* ----------------------------------------------------------------------
 * Funcao principal do modulo.
 *
 * Parametros:
 *   ip         - endereco IPv4 a varrer (deve ser de rede privada)
 *   porta_ini  - primeira porta da faixa (minimo 1)
 *   porta_fim  - ultima porta da faixa (maximo 65535, >= porta_ini)
 *   timeout_ms - tempo maximo de espera por porta, em milissegundos
 *   res        - ponteiro para a estrutura onde o resultado sera gravado
 *                (estrutura passada por referencia, isto e, por ponteiro,
 *                para que a funcao possa alterar o conteudo do chamador)
 *
 * Retorno: 1 se a varredura foi executada (mesmo que nao encontre
 * nenhuma porta aberta); 0 se algum parametro for invalido ou se o IP
 * nao for de rede privada. Nesses casos, res->erro fica 1 e a mensagem
 * explicando o motivo pode ser obtida com portscan_erro_msg().
 * ---------------------------------------------------------------------- */
int portscan_varrer(const char *ip, int porta_ini, int porta_fim,
                    int timeout_ms, ResultadoScan *res);

/* Devolve a mensagem de erro da ultima operacao que falhou (equivalente a
 * mensagem de erro pedida no trabalho para falhas de abertura de arquivo
 * ou de alocacao de memoria: aqui, a falha e de parametro ou de rede). */
const char *portscan_erro_msg(void);

/* Imprime, de forma legivel, o conteudo de um ResultadoScan (estrutura
 * passada por referencia/ponteiro, por eficiencia: evita copiar a
 * estrutura inteira, que contem um vetor de 65535 posicoes). */
void portscan_exibir_resultado(const ResultadoScan *res);

int exe_port_scan(const char *ip, int porta_inicial, int porta_final);

#endif

