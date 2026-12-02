#include <stdio.h>
#include "brute_force.h"
#include "sql_injection.h"
#include "port_scan.h"

/*Exibe o desenho do programa*/

void desenhoMenu() {
    const char *desenho[] = {
        "   ####  #   #  #####  #####   ####  #   #  ####   #       ###   ####   #####",
        "  #      #   #    #      #    #      #   #  #   #  #      #   #  #   #  #    ",
        "   ###   # # #    #      #    #      #####  ####   #      #####  #   #  #### ",
        "      #  ## ##    #      #    #      #   #  #   #  #      #   #  #   #  #    ",
        "  ####   #   #  #####    #     ####  #   #  ####   #####  #   #  ####   #####",
        "",
        "           .-----------------------------------------.",
        "    .--.  /   .---.                   .---------.    \\___________________.",
        "   /    \\/   /  +  \\    o     o       |  _____  |     _________________  `-._",
        "  |  ()  |   |-- + --|                | |_____| |    /                    __.-'",
        "   \\    /\\    \\  +  /         ___      '---------'   /________________..-'",
        "    `--'  \\    `---'         (___)                   /",
        "           `-----------------------------------------'",
        "              ''''''''''''''''''''''''''''''''''''''''''",
    };
    int total = sizeof(desenho) / sizeof(desenho[0]);

    for (int i = 0; i < total; i++) {
        puts(desenho[i]);
    }
}

/*Exibe o menu*/

void menu(){

    int resposta;

    char ip[64] = "";
    char user[64] = "";
    char senha[300] = "";
    int porta = 0;
    int portaInicial;
    int portaFinal;

    desenhoMenu();

    while(resposta != 6){

        printf("---------------------------------------------------------------------------------------");
        printf("\n\n1 - Informar endereço IP\n");
        printf("2 - Informar Porta\n");
        printf("3 - Usar Módulo Port Scan\n");
        printf("4 - Usar Módulo Brute Force\n");
        printf("5 - Usar Módulo SQL Injection\n");
        printf("6 - Sair\n\n");

        scanf("%d", &resposta);

        switch(resposta){
            case 1:
                printf("Digite o IP alvo: ");
                scanf("%63s", &ip);

                break;

            case 2:
                printf("Digite a porta alvo: ");
                scanf("%d", &porta);

                break;

            case 3:
                if(ip[0] == '\0'){
                    printf("IP alvo não definido\n");
                } else {
                    printf("Digite a porta inicial: ");
                    scanf("%d", &portaInicial);

                    printf("Digite a porta final: ");
                    scanf("%d", &portaFinal);

                    exe_port_scan(ip, portaInicial, portaFinal);
                }

                break;


            case 4:
                if(ip[0] == '\0'){
                    printf("IP alvo não definido\n");
                } else if(porta == 0){
                    printf("Porta alvo não definida\n");
                } else {
                    printf("Digite o usuario: ");
                    scanf("%63s", user);

                    exe_brute_force(ip, user, porta);
                }

                break;

            case 5:
                if(ip[0] == '\0'){
                    printf("IP alvo não definido\n");
                } else if(porta == 0){
                    printf("Porta alvo não definida\n");
                } else{
                    printf("Digite o usuário alvo: ");
                    scanf("%63s", &user);

                    printf("Digite a senha do usuário: ");
                    scanf("%63s", &senha);

                    exe_sql_injection(ip, porta, user, senha);
                }

                break;

            case 6:
                break;

            default:
                printf("Digite um valor válido\n");
        }
    }
}
