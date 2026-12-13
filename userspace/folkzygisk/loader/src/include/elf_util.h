#ifndef ELF_UTIL_H
#define ELF_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <link.h>
#include <sys/types.h>

#define SHT_GNU_HASH 0x6ffffff6

typedef void (*linker_simple_func_t)(void);
typedef void (*linker_ctor_function_t)(int, char **, char **);
typedef void (*linker_dtor_function_t)(void);

typedef struct {
  char *elf;
  void *base;
  ElfW(Ehdr) *header;
  size_t size;
  off_t bias;
  ElfW(Shdr) *section_header;

  ElfW(Shdr) *dynsym;
  ElfW(Off) dynsym_offset;
  ElfW(Sym) *dynsym_start;
  ElfW(Shdr) *strtab;
  ElfW(Off) symstr_offset;
  void *strtab_start;

  uint32_t nbucket_;
  uint32_t *bucket_;
  uint32_t *chain_;

  uint32_t gnu_nbucket_;
  uint32_t gnu_symndx_;
  uint32_t gnu_bloom_size_;
  uint32_t gnu_shift2_;
  uintptr_t *gnu_bloom_filter_;
  uint32_t *gnu_bucket_;
  uint32_t *gnu_chain_;

  ElfW(Shdr) *symtab;
  ElfW(Off) symtab_offset;
  size_t symtab_size;
  size_t symtab_count;
  ElfW(Sym) *symtab_start;
  ElfW(Off) symstr_offset_for_symtab;

  ElfW(Sym) **symtabs_;
  size_t symtabs_count_;

  uint8_t *debugdata;
  size_t debugdata_size;
  ElfW(Ehdr) *debug_header;
  ElfW(Sym) *debug_symtab_start;
  size_t debug_symtab_count;
  const char *debug_strtab;
  size_t debug_strtab_size;
} ElfImg;

void ElfImg_destroy(ElfImg *img);

ElfImg *ElfImg_create(const char *elf, void *base);

ElfW(Addr) getSymbOffset(ElfImg *img, const char *name, unsigned char *sym_type);

ElfW(Addr) getSymbAddress(ElfImg *img, const char *name);

ElfW(Addr) getSymbAddressByPrefix(ElfImg *img, const char *prefix);

void *getSymbValueByPrefix(ElfImg *img, const char *prefix);

bool getSymbInfo(ElfImg *img, const char *name, bool prefix, void **addr, size_t *size);

void forEachSymb(ElfImg *img,
                 bool (*callback)(const char *name, void *addr, size_t size, void *data),
                 void *data);

uintptr_t elf_phdr_ehdr_addr(const struct dl_phdr_info *info);

#endif
