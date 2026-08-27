#include"indcpa.h"
#include"randombytes.h"
#include"params.h"
#include"polyvec.h"
#include"reduce.h"
#include"oracle.h"
#include<stdio.h>


int main()
{
    int queries = 0;

    FILE* fp = fopen("../results/kyber-512.log","r+");
    if(fp == NULL)
    {
        printf("failed to open the file \n");
        fclose(fp);
        return -1;
    }
    
    for(int i = 0; i < 1000;i++)
    {
        kyber_512_kma_attack(&queries);
        fprintf(fp,"the %dth attack costs us %d queries to recover the secret key\n",i+1,queries);
    }
    
    fclose(fp);
    return 0;
}