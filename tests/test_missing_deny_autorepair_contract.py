from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
class MissingDenyRepairContract(unittest.TestCase):
    def test_only_missing_deny_is_repaired_and_validated_again(self):
        src=(ROOT/"src/ps5_runtime_io.c").read_text()
        start=src.index("int nf_ps5_load_policy(")
        tail=src[start:src.index("static const char *custom_path(",start)]
        self.assertIn("deny && database_state==NF_READ_BYTES_MISSING",tail)
        self.assertIn("restore_missing_deny_database()==0",tail)
        self.assertIn("database_state=read_database_bytes_status(db,&bytes,&size);",tail)
        self.assertIn("load_or_prepare_official(policy,list,list_size,bytes,size)",tail)
        self.assertIn("if(auto_repaired && applied==0 && !policy->base_cidr_count)",tail)
        self.assertIn("if(database_state!=NF_READ_BYTES_OK)",tail)
        self.assertNotIn("read_database_bytes(db,&bytes,&size)!=0",tail)
    def test_latest_validated_source_first_and_never_rollback(self):
        io=(ROOT/"src/ps5_runtime_io.c").read_text()
        helper=io[io.index("static int restore_missing_deny_database("):
                  io.index("int nf_ps5_load_policy(")]
        self.assertLess(helper.index("nf_ps5_safeguard_read_verified_backup("),
                        helper.index("nf_ps5_safeguard_embedded_baseline_allowed("))
        self.assertIn("nf_standalone_load_safeguard_latest(",helper)
        self.assertIn("nf_bootstrap_publish_missing_at(",helper)
        self.assertNotIn("nf_db_fetch_update(",helper)
        self.assertIn("save_base_recovery_copy(backup,base,size)",io)
        self.assertLess(io.index("save_base_recovery_copy(backup,base,size)"),
                        io.index("return save_receipt(receipt,record,sizeof(record));"))
        self.assertIn("existing_regular_file_status(backup)==0",io)
        bootstrap=(ROOT/"src/standalone_bootstrap.c").read_text()
        self.assertIn('"safeguard-mode.bin"',bootstrap)
        self.assertIn('"deny-ip.db"',bootstrap)
    def test_publication_is_exclusive(self):
        impl=(ROOT/"src/install_resources.c").read_text()
        code=impl[impl.index("int nf_bootstrap_publish_missing_at("):]
        self.assertIn("stat_entry(dirfd,name,&st)",code)
        self.assertIn("install_one(dirfd,&asset)",code)
        self.assertIn("if(rc==1)return 0;",code)
        self.assertNotIn("renameat(",code)
