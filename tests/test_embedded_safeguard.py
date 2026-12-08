"""Native host regression: the standalone safeguard is source-bound and immutable."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
SOURCES=[
    "src/standalone_bootstrap.c", "src/install_resources.c",
    "src/active_base.c", "src/active_table.c", "src/domain_ip_database.c",
    "src/config.c", "src/rule_engine.c", "src/domain_list.c",
    "src/policy_file.c", "src/policy_split.c",
    "src/third_party/sha256/sha256.c",
]
HARNESS=r"""
#include "install_resources.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
int main(int argc,char **argv){
    if(argc==3 && !strcmp(argv[1],"bootstrap")){
        assert(mkdir(argv[2],0700)==0);
        int fd=open(argv[2],O_RDONLY);
        assert(fd>=0);
        assert(nf_standalone_install_resources(fd)==1);
        assert(unlinkat(fd,"deny-ip.db",0)==0);
        assert(nf_standalone_install_resources(fd)==0);
        assert(faccessat(fd,"deny-ip.db",F_OK,0)!=0);
        close(fd);
        puts("missing source=NOT_RESTORED");
        return 0;
    }
    nf_firewall_policy policy;
    nf_firewall_policy_init(&policy);
    int rc=nf_standalone_load_safeguard(&policy);
    if(argc==1){
        assert(rc==0);
        assert(policy.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT);
        assert(policy.runtime.block_wan && nf_config_wan_rewrite_enabled(&policy.runtime));
        assert(policy.filters.default_out==NF_ACTION_ALLOW);
        assert(policy.deny_domains.count>=1000);
        assert(policy.base_cidr_count>0);
        assert(policy.domain_database_loaded);
        assert(policy.filters.rule_count==0);
        puts("embedded safeguard=VALIDATED");
        /* Updated local source may differ from packaged DB but must be
         * validated and must select actual destinations. */
        static const char latest[]=
           "# nanoFirewall domain-ip v1\nprovider\t*.2k.com\t192.0.2.0/24\n";
        nf_firewall_policy current;
        nf_firewall_policy_init(&current);
        assert(nf_standalone_load_safeguard_latest(&current,latest,
               sizeof(latest)-1u,1)==0);
        assert(current.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT);
        assert(current.base_cidr_count>0);
        assert(current.domain_database_loaded);
        nf_firewall_policy_free(&current);
        nf_firewall_policy_init(&current);
        assert(nf_standalone_load_safeguard_latest(&current,latest,
               sizeof(latest)-1u,0)!=0);
        assert(nf_standalone_load_safeguard_latest(&current,
               "bad-source",10,1)!=0);
        nf_firewall_policy_free(&current);
        puts("latest verified local base=VALIDATED");
    }else{
        assert(rc!=0);
        puts("embedded safeguard=REFUSED_CORRUPT");
    }
    nf_firewall_policy_free(&policy);
    return 0;
}
"""

class EmbeddedSafeguardTests(unittest.TestCase):
    def test_hash_bound_resources_and_corruption(self):
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)
            include=out/"bootstrap_assets.inc"
            subprocess.run(
                ["python3",str(ROOT/"tools/embed_install_resources.py"),
                 "--output",str(include)],cwd=ROOT,check=True)
            generated=include.read_text()
            self.assertIn("deny-official-active.db",generated)
            native=out/"safeguard_test.c"
            native.write_text(HARNESS)
            exe=out/"safeguard_test"
            command=["cc","-std=gnu11","-Wall","-Wextra","-Werror",
                     "-O1","-I",str(ROOT/"src"),"-I",str(out),
                     *[str(ROOT/p) for p in SOURCES],str(native),"-o",str(exe)]
            subprocess.run(command,check=True)
            subprocess.run([str(exe)],check=True)
            subprocess.run([str(exe),"bootstrap",str(out/"first-run")],check=True)
            # Corrupt exactly the first byte of the prepared deny snapshot.
            match=re.search(r"(static const unsigned char nf_asset_5\[\] = \{\s*)(\d+)",generated)
            self.assertIsNotNone(match)
            first=int(match.group(2))
            include.write_text(generated[:match.start(2)]+str(first^1)+generated[match.end(2):])
            subprocess.run(command,check=True)
            subprocess.run([str(exe),"corrupt"],check=True)

if __name__=="__main__":
    unittest.main()
