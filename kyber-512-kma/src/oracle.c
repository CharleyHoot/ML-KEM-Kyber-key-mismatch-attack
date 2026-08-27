#include"oracle.h"
#include"indcpa.h"
#include"randombytes.h"
#include"params.h"
#include"reduce.h"
#include<stdbool.h>
#include<stdio.h>
#include<memory.h>
#include<math.h>



int oracle(const uint8_t* ct,uint8_t* m,uint8_t* sk)
{
    uint8_t m_dec[KYBER_INDCPA_MSGBYTES];
    indcpa_dec(m_dec,ct,sk);

    int cmp = memcmp(m,m_dec,KYBER_INDCPA_MSGBYTES);
    return (cmp == 0) ? 1 : 0;
}

void pack_modified_ct(uint8_t* ct, polyvec* pb,poly* v)
{
    polyvec_compress(ct,pb);
    ct = ct + KYBER_POLYVECCOMPRESSEDBYTES;

    uint8_t t[2];
    for(int i=0;i<KYBER_N/2;i++) {
        for(int j = 0;j<2;j++)
        {
            t[j] = v->coeffs[2*i+j] & 0x0F ;    //we get the low 4 bits
        }
        ct[0] = (t[0] >> 0) | (t[1] << 4);
        ct = ct + 1;
    }
}


void enc_modified(uint8_t* ct ,int dim,int16_t h ,int k)
{
    polyvec pb = {0};
    poly v = {0};

    k == 0 ? (pb.vec[dim].coeffs[0] = (int16_t)lround((double)KYBER_Q / 16)) : (pb.vec[dim].coeffs[KYBER_N - k] = (int16_t)(-lround((double)KYBER_Q / 16)));

    polyvec_reduce(&pb);

    v.coeffs[0] = h;

    pack_modified_ct(ct,&pb,&v);

}

void kyber_512_kma_attack(int* queries)
{
    uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES];
    uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES];
    uint8_t gen_coins[KYBER_SYMBYTES];
    uint8_t m[KYBER_INDCPA_MSGBYTES] = { 0 };
    uint8_t ct[KYBER_CIPHERTEXTBYTES];

    int16_t sk_rec[KYBER_K][KYBER_N] = { 0 };

    *queries = 0;
    m[0] = 0x01;
    randombytes(gen_coins,KYBER_SYMBYTES);

    indcpa_keypair_derand(pk,sk,gen_coins);

    for(int dim = 0; dim < KYBER_K; dim++)
    {
        for(int k = 0; k < KYBER_N; k++)
        {
            enc_modified(ct,dim,4,k);
            if(oracle(ct,m,sk))    //oracle returns 1
            {
                (*queries)++;
                enc_modified(ct,dim,3,k);
                if(oracle(ct,m,sk)) //oracle returns 1
                {
                    (*queries)++;
                    enc_modified(ct,dim,2,k);
                    if(oracle(ct,m,sk)) //oracles returns 1
                    {
                        (*queries)++;
                        sk_rec[dim][k] = -3;
                    }else{
                        (*queries)++;
                        sk_rec[dim][k] = -2;
                    }
                }else{
                    (*queries)++;
                    sk_rec[dim][k] = -1;
                }
            }else{                 //oracle returns 0
                (*queries)++;
                enc_modified(ct,dim,6,k);
                if(oracle(ct,m,sk)) //oracle returns 1
                {
                    (*queries)++;
                    enc_modified(ct,dim,5,k);
                    if(oracle(ct,m,sk))  //oracle returns 1
                    {
                        (*queries)++;
                        sk_rec[dim][k] = 0;
                    }else{
                        (*queries)++;
                        sk_rec[dim][k] = 1;
                    }
                }else{
                    (*queries)++;
                    enc_modified(ct,dim,7,k);
                    if(oracle(ct,m,sk))   //oracle returns 1
                    {
                        (*queries)++;
                        sk_rec[dim][k] = 2;
                    }else{
                        (*queries)++;
                        sk_rec[dim][k] = 3;
                    }
                }
                
            }
        }
    }


    polyvec poly_sk;
    polyvec_frombytes(&poly_sk,sk);
    polyvec_invntt_tomont(&poly_sk);
    
    int16_t sk_arr[KYBER_K][KYBER_N];
    for(int i = 0 ; i < KYBER_K; i++)
    {
        for(int j = 0; j < KYBER_N; j++)
        {
            int16_t x = montgomery_reduce(poly_sk.vec[i].coeffs[j]);
            sk_arr[i][j] = barrett_reduce(x);
        }
    }

    bool cmp = true;
    for(int i = 0 ; i < KYBER_K; i++)
    {
        for(int j = 0; j < KYBER_N; j++)
        {
            if(sk_arr[i][j] != sk_rec[i][j])
            {
                cmp = false;
            }
        }
    }



    if(cmp)
    {
        // printf("successfully recovered the secret key \n");
        // printf("it costs us %d queries to recover the kyber-768 secret key\n",*queries);
    }else{
        printf("something is wrong!\n");
    }

}
