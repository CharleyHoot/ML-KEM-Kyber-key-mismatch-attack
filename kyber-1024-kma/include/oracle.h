#include"indcpa.h"

//oracle accepts three parameters 
//ct is the ciphertext
//m is the plaintext
//sk is the private key
int oracle(const uint8_t* ct,uint8_t* m,uint8_t* sk);

//we pack the ciphertext ourselves
void pack_modified_ct(uint8_t* ct, polyvec* pb,poly* v);

void enc_modified(uint8_t* ct ,int dim,int16_t h ,int k);

void kyber_1024_kma_attack(int* queries);