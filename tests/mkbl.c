// BitLocker Mounter. Copyright (C) 2026 avalon-biskup
// SPDX-License-Identifier: GPL-2.0-or-later
// Builds a synthetic BitLocker (v2, AES-XTS-128) volume around a plain NTFS (or FAT) image. TEST USE ONLY.
// Environment: CBC=1 "compatible mode"; BEK=<file> also adds a startup key and writes its key file; CLEAR=1 suspends
// protection; TOGO=<FAT image as large as the result> makes a BitLocker To Go volume with that discovery volume.
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
typedef uint8_t u8;
static void p16(u8*p,uint16_t v){memcpy(p,&v,2);} static void p32(u8*p,uint32_t v){memcpy(p,&v,4);} static void p64(u8*p,uint64_t v){memcpy(p,&v,8);}
static uint32_t crc(const u8*b,size_t n){uint32_t c=~0u;while(n--){c^=*b++;for(int k=0;k<8;k++)c=c&1?(c>>1)^0xEDB88320:c>>1;}return ~c;}
static void stretch(const u8*h,const u8*salt,u8*out){u8 s[88]={0};memcpy(s+32,h,32);memcpy(s+64,salt,16);for(uint64_t i=0;i<0x100000;i++){memcpy(s+80,&i,8);SHA256(s,88,out);memcpy(s,out,32);}}
static void ccm(const u8*key,const u8*nonce,const u8*in,int n,u8*out,u8*mac){EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new();int l;
 EVP_EncryptInit_ex(c,EVP_aes_256_ccm(),0,0,0);EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_CCM_SET_IVLEN,12,0);EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_CCM_SET_TAG,16,0);
 EVP_EncryptInit_ex(c,0,0,key,nonce);EVP_EncryptUpdate(c,0,&l,0,n);EVP_EncryptUpdate(c,out,&l,in,n);EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_CCM_GET_TAG,16,mac);EVP_CIPHER_CTX_free(c);}
static u8 vmk[32],fvek[32];
static int keydatum(u8*p,const u8*k,uint16_t algo){memset(p,0,44);p16(p,44);p16(p+4,1);p16(p+6,1);p16(p+8,algo);memcpy(p+12,k,32);return 44;}
static int ccmdatum(u8*p,uint16_t entry,const u8*key,const u8*plain,u8 seed){memset(p,0,36);p16(p,36+44);p16(p+2,entry);p16(p+4,5);p16(p+6,1);memset(p+8,seed,12);ccm(key,p+8,plain,44,p+36,p+20);return 80;}
static int vmkdatum(u8*p,const u8*inter,const u8*salt,uint16_t range,u8 seed){memset(p,0,36);p16(p,144);p16(p+2,2);p16(p+4,8);p16(p+6,1);memset(p+8,seed,16);p16(p+34,range);
 u8*q=p+36;memset(q,0,28);p16(q,28);p16(q+4,3);p16(q+6,1);p16(q+8,0x1000);memcpy(q+12,salt,16);
 u8 k[44];keydatum(k,vmk,0x2003);ccmdatum(q+28,0,inter,k,seed+1);return 144;}
static int cbc; // env CBC=1: AES-128-CBC (Windows "compatible mode"), else XTS
static void xts(uint64_t sec,const u8*in,u8*out){if(cbc){u8 iv[16]={0};uint64_t a=sec*512;memcpy(iv,&a,8);int l;EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new();EVP_EncryptInit_ex(c,EVP_aes_128_ecb(),0,fvek,0);EVP_CIPHER_CTX_set_padding(c,0);u8 t[32];EVP_EncryptUpdate(c,t,&l,iv,16);memcpy(iv,t,16);EVP_CIPHER_CTX_reset(c);EVP_EncryptInit_ex(c,EVP_aes_128_cbc(),0,fvek,iv);EVP_CIPHER_CTX_set_padding(c,0);EVP_EncryptUpdate(c,out,&l,in,512);EVP_CIPHER_CTX_free(c);return;}u8 iv[16]={0};memcpy(iv,&sec,8);int l;EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new();EVP_EncryptInit_ex(c,EVP_aes_128_xts(),0,fvek,iv);EVP_EncryptUpdate(c,out,&l,in,512);EVP_CIPHER_CTX_free(c);}
int main(int c,char**v){ // ntfs.img out.img password recovery(48 digits w/ dashes)
 cbc=getenv("CBC")!=0;FILE*f=fopen(v[1],"rb"),*o=fopen(v[2],"wb");fseek(f,0,SEEK_END);uint64_t n=ftell(f);rewind(f);
 uint64_t pad=2<<20,total=n+pad,V=getenv("TOGO")?1<<20:8192; uint64_t info[3]={n,n+0x20000,n+0x40000},B=n+0x80000;
 for(int i=0;i<32;i++){vmk[i]=i*7+3;fvek[i]=i*13+1;}
 u8*plain=calloc(1,total);fread(plain,1,n,f);u8*enc=malloc(total);
 for(uint64_t s=0;s<total/512;s++)xts(s,plain+s*512,enc+s*512);
 for(int s=0;s<V/512;s++)xts(B/512+s,plain+s*512,enc+B+s*512);
 memset(enc,0,8192);u8*h=enc;memcpy(h,"\xeb\x58\x90-FVE-FS-",11);p16(h+0xb,512);h[0xd]=8;h[0x15]=0xf8;
 static const u8 guid[16]={0x3b,0xd6,0x67,0x49,0x29,0x2e,0xd8,0x4a,0x83,0x99,0xf6,0xa3,0x39,0xe3,0xd0,0x01};
 memcpy(h+0xa0,guid,16);for(int i=0;i<3;i++)p64(h+0xb0+8*i,info[i]);h[510]=0x55;h[511]=0xaa;
 if(getenv("TOGO")){FILE*g=fopen(getenv("TOGO"),"rb");fread(enc,1,V,g);fclose(g);memcpy(h+3,"MSWIN4.1",8);memcpy(h+0x1a8,guid,16);for(int i=0;i<3;i++)p64(h+0x1b8+8*i,info[i]);}
 u8 m[4096]={0};u8*d=m+0x70;
 u8 salt1[16],salt2[16],H[32],K[32],u16[512];memset(salt1,0x11,16);memset(salt2,0x22,16);
 int pl=strlen(v[3]);for(int i=0;i<pl;i++){u16[2*i]=v[3][i];u16[2*i+1]=0;}
 SHA256(u16,pl*2,H);SHA256(H,32,H);stretch(H,salt1,K);d+=vmkdatum(d,K,salt1,0x2000,0x31);
 u8 rk[16];char*tok=strdup(v[4]),*sv;int i=0;for(char*t=strtok_r(tok,"-",&sv);t;t=strtok_r(0,"-",&sv))p16(rk+2*i++,atoi(t)/11);
 SHA256(rk,16,H);stretch(H,salt2,K);d+=vmkdatum(d,K,salt2,0x0800,0x41);
 if(getenv("BEK")){u8 x[32];for(int j=0;j<32;j++)x[j]=j*5+9; // external key protector + its .BEK file
  u8*q=d;memset(q,0,36);p16(q,116);p16(q+2,2);p16(q+4,8);p16(q+6,1);memset(q+8,0x61,16);p16(q+34,0x0200);u8 kk[44];keydatum(kk,vmk,0x2003);ccmdatum(q+36,0,x,kk,0x62);d+=116;
  u8 f2[124]={0};p32(f2,124);p32(f2+4,1);p32(f2+8,0x30);p32(f2+12,124);memset(f2+16,0x66,16);u8*e=f2+48;p16(e,76);p16(e+2,6);p16(e+4,9);p16(e+6,1);memset(e+8,0x61,16);keydatum(e+32,x,0x2002);
  FILE*g=fopen(getenv("BEK"),"wb");fwrite(f2,1,124,g);fclose(g);}
 if(getenv("CLEAR")){u8 x[32];for(int j=0;j<32;j++)x[j]=j*3+1;
  u8*q=d;memset(q,0,36);p16(q,160);p16(q+2,2);p16(q+4,8);p16(q+6,1);memset(q+8,0x71,16);p16(q+34,0);keydatum(q+36,x,0x2002);u8 kk[44];keydatum(kk,vmk,0x2003);ccmdatum(q+80,0,x,kk,0x72);d+=160;}
 u8 k[44];keydatum(k,fvek,cbc?0x8002:0x8004);d+=ccmdatum(d,3,vmk,k,0x51);
 memset(d,0,24);p16(d,24);p16(d+4,15);p16(d+6,1);p64(d+8,B);p64(d+16,V);d+=24;
 uint32_t ds=d-(m+0x40);while((ds+0x40)%16)ds++;
 memcpy(m,"-FVE-FS-",8);p16(m+8,(ds+0x40)/16);p16(m+10,2);p16(m+12,4);p16(m+14,4);p64(m+16,total);p32(m+0x1c,V/512);for(i=0;i<3;i++)p64(m+0x20+8*i,info[i]);p64(m+0x38,B);
 u8*D=m+0x40;p32(D,ds);p32(D+4,1);p32(D+8,0x30);p32(D+12,ds);memset(D+16,0x77,16);p32(D+32,10);p16(D+36,cbc?0x8002:0x8004);
 uint32_t ms=ds+0x40;p16(m+ms,8);p16(m+ms+2,2);p32(m+ms+4,crc(m,ms));
 for(i=0;i<3;i++)memcpy(enc+info[i],m,4096);
 fwrite(enc,1,total,o);fclose(o);return 0;}
