#include "../src/domain_list.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    nf_domain_list list; nf_domain_list_init(&list);
    assert(nf_domain_list_add(&list,"Google.COM")==NF_DOMAIN_OK);
    assert(strcmp(list.items[0],"google.com")==0);
    assert(nf_domain_list_add(&list,"*.wikipedia.org")==NF_DOMAIN_OK);
    assert(nf_domain_list_add(&list,"*playstation*")==NF_DOMAIN_OK);
    assert(nf_domain_list_add(&list,"google.com")==NF_DOMAIN_DUPLICATE);
    assert(nf_domain_list_add(&list,"https://sony.com")==NF_DOMAIN_BAD_PATTERN);
    assert(nf_domain_list_add(&list,"*")==NF_DOMAIN_BAD_PATTERN);
    nf_domain_list_free(&list);
    assert(list.items==NULL && list.count==0);
    puts("domain list tests: PASS");
    return 0;
}
