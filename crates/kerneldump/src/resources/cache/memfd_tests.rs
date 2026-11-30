use super::super::provenance_tests::TestBtf;
use super::*;
use std::io::Write;

const BASE: u64 = 0xffff888000000000;
const TASK1: u64 = BASE + 0x100;
const TASK2: u64 = BASE + 0x140;
const MM1: u64 = BASE + 0x200;
const MM2: u64 = BASE + 0x240;
const VMA1: u64 = BASE + 0x300;
const VMA2: u64 = BASE + 0x380;
const FILE: u64 = BASE + 0x400;
const INODE: u64 = BASE + 0x500;
const MAPPING: u64 = BASE + 0x600;

fn seed() -> MemfdSeed {
    MemfdSeed {
        start: 0x10000,
        end: 0x11000,
        page_offset: 0,
        inode: 123,
    }
}

fn fixture(run: impl FnOnce(&mut Scan<'_, '_>, &File)) {
    let mut b = TestBtf::new();
    let u64t = b.int("u64", 8);
    let ptr = b.record(&[0, 2 << 24, 0]);
    let rb = b.structure("rb_node", 16, &[("rb_left", ptr, 0), ("rb_right", ptr, 8)]);
    let root = b.structure("rb_root", 8, &[("rb_node", ptr, 0)]);
    let cached = b.structure("rb_root_cached", 8, &[("rb_root", root, 0)]);
    let shared = b.structure("vma_shared", 16, &[("rb", rb, 0)]);
    b.structure(
        "task_struct",
        24,
        &[("pid", u64t, 0), ("start_time", u64t, 8), ("mm", ptr, 16)],
    );
    let mt = b.structure("maple_tree", 8, &[("ma_root", ptr, 0)]);
    b.structure("mm_struct", 8, &[("mm_mt", mt, 0)]);
    b.structure(
        "vm_area_struct",
        64,
        &[
            ("vm_start", u64t, 0),
            ("vm_end", u64t, 8),
            ("vm_mm", ptr, 16),
            ("vm_file", ptr, 24),
            ("vm_pgoff", u64t, 32),
            ("vm_flags", u64t, 40),
            ("shared", shared, 48),
        ],
    );
    b.structure("file", 16, &[("f_inode", ptr, 0), ("f_mapping", ptr, 8)]);
    b.structure("files_struct", 8, &[("fdt", ptr, 0)]);
    b.structure(
        "fdtable",
        24,
        &[("max_fds", u64t, 0), ("fd", ptr, 8), ("open_fds", ptr, 16)],
    );
    b.structure(
        "inode",
        40,
        &[
            ("i_mode", u64t, 0),
            ("i_nlink", u64t, 8),
            ("i_ino", u64t, 16),
            ("i_sb", ptr, 24),
            ("i_size", u64t, 32),
        ],
    );
    b.structure("super_block", 8, &[("s_magic", u64t, 0)]);
    let xa = b.structure("xarray", 8, &[("xa_head", ptr, 0)]);
    let slots = b.record(&[0, 3 << 24, 0, ptr, u64t, 64]);
    b.structure("xa_node", 520, &[("shift", u64t, 0), ("slots", slots, 8)]);
    b.structure(
        "address_space",
        24,
        &[("host", ptr, 0), ("i_mmap", cached, 8), ("i_pages", xa, 16)],
    );
    b.structure("page", 64, &[("flags", u64t, 0), ("mapping", ptr, 24)]);
    b.structure("folio", 64, &[("index", u64t, 32)]);
    let en = b.name("pageflags");
    let head = b.name("PG_head");
    let uptodate = b.name("PG_uptodate");
    b.record(&[en, (6 << 24) | 2, 4, head, 3, uptodate, 4]);
    let path =
        std::env::temp_dir().join(format!("kerneldump_memfd_{}_{}", std::process::id(), now()));
    let mut core = std::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut data = vec![0u8; 16 * PAGE as usize];
    let mut put = |va: u64, value: u64| {
        let at = (va - BASE) as usize;
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };
    for (task, pid, mm, vma) in [(TASK1, 42, MM1, VMA1), (TASK2, 43, MM2, VMA2)] {
        put(task, pid);
        put(task + 8, 123456 + pid);
        put(task + 16, mm);
        put(mm, vma);
        put(vma, 0x10000);
        put(vma + 8, 0x11000);
        put(vma + 16, mm);
        put(vma + 24, FILE);
        put(vma + 40, 8);
    }
    put(VMA1 + 56, VMA2 + 48);
    put(FILE, INODE);
    put(FILE + 8, MAPPING);
    put(INODE, 0x8000);
    put(INODE + 16, 123);
    put(INODE + 24, BASE + 0x700);
    put(INODE + 32, PAGE);
    put(BASE + 0x700, 0x01021994);
    put(MAPPING, INODE);
    put(MAPPING + 8, VMA1 + 48);
    let page = BASE + 0x8000 + 12 * 64;
    put(MAPPING + 16, page);
    put(page + 24, MAPPING);
    core.write_all(&data).unwrap();
    let segs = [Segment {
        offset: 0,
        va: BASE,
        pa: 0,
        bytes: data.len() as u64,
    }];
    let ram = [(0, data.len() as u64)];
    let mut plan = Resources::default();
    let mut scan = Scan {
        mm_owners: BTreeMap::new(),
        cache: CacheState::default(),
        code_targets: vec![],
        btf: b.finish(),
        live: Live {
            core: &core,
            segs: &segs,
            ram: &ram,
            deadline: now() + 5_000_000_000,
            read_limit: MAX_READ_BYTES,
            read_bytes: Cell::new(0),
            calls: Cell::new(0),
            root: 0,
            levels: 4,
        },
        plan: &mut plan,
        fields: RefCell::new(HashMap::new()),
        vmemmap: BASE + 0x8000,
        page_size: 64,
        files: BTreeSet::new(),
        tables: BTreeSet::new(),
        tasks: 0,
        thread_tasks: BTreeSet::new(),
        fd_refs: 0,
        sockets: 0,
        skbs: 0,
        policy_truncations: 0,
        task_identity: json!({"pid":42}),
        task_checks: vec![],
    };
    scan.index_mm_owner(TASK1, 42).unwrap();
    scan.index_mm_owner(TASK2, 43).unwrap();
    run(&mut scan, &core);
    drop(scan);
    drop(core);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn pure_btf_scan_mm_discovers_memfd_and_cow_and_excludes_linked_tmpfs() {
    let mut b = TestBtf::new();
    let u8t = b.int("u8", 1);
    let u64t = b.int("u64", 8);
    let ptr = b.record(&[0, 2 << 24, 0]);
    let rb = b.structure("rb_node", 16, &[("rb_left", ptr, 0), ("rb_right", ptr, 8)]);
    let root = b.structure("rb_root", 8, &[("rb_node", ptr, 0)]);
    let cached = b.structure("rb_root_cached", 8, &[("rb_root", root, 0)]);
    let shared = b.structure("vma_shared", 16, &[("rb", rb, 0)]);
    b.structure(
        "task_struct",
        24,
        &[("pid", u64t, 0), ("start_time", u64t, 8), ("mm", ptr, 16)],
    );
    let mt = b.structure("maple_tree", 8, &[("ma_root", ptr, 0)]);
    b.structure("mm_struct", 8, &[("mm_mt", mt, 0)]);
    let meta = b.structure("maple_metadata", 2, &[("end", u8t, 0)]);
    let pivots15 = b.record(&[0, 3 << 24, 0, ptr, u64t, 15]);
    let slots16 = b.record(&[0, 3 << 24, 0, ptr, u64t, 16]);
    let mr64 = b.structure(
        "maple_range_64",
        256,
        &[
            ("pivot", pivots15, 0),
            ("slot", slots16, 120),
            ("meta", meta, 248),
        ],
    );
    let ma64 = b.structure(
        "maple_arange_64",
        256,
        &[
            ("pivot", pivots15, 0),
            ("slot", slots16, 120),
            ("meta", meta, 248),
        ],
    );
    b.structure(
        "maple_node",
        264,
        &[
            ("parent", ptr, 0),
            ("slot", slots16, 8),
            ("mr64", mr64, 8),
            ("ma64", ma64, 8),
        ],
    );
    b.structure(
        "vm_area_struct",
        64,
        &[
            ("vm_start", u64t, 0),
            ("vm_end", u64t, 8),
            ("vm_mm", ptr, 16),
            ("vm_file", ptr, 24),
            ("vm_pgoff", u64t, 32),
            ("vm_flags", u64t, 40),
            ("shared", shared, 48),
        ],
    );
    b.structure("file", 16, &[("f_inode", ptr, 0), ("f_mapping", ptr, 8)]);
    b.structure("files_struct", 8, &[("fdt", ptr, 0)]);
    b.structure(
        "fdtable",
        24,
        &[("max_fds", u64t, 0), ("fd", ptr, 8), ("open_fds", ptr, 16)],
    );
    b.structure(
        "inode",
        40,
        &[
            ("i_mode", u64t, 0),
            ("i_nlink", u64t, 8),
            ("i_ino", u64t, 16),
            ("i_sb", ptr, 24),
            ("i_size", u64t, 32),
        ],
    );
    b.structure("super_block", 8, &[("s_magic", u64t, 0)]);
    let xa = b.structure("xarray", 8, &[("xa_head", ptr, 0)]);
    let slots = b.record(&[0, 3 << 24, 0, ptr, u64t, 64]);
    b.structure("xa_node", 520, &[("shift", u64t, 0), ("slots", slots, 8)]);
    b.structure(
        "address_space",
        24,
        &[("host", ptr, 0), ("i_mmap", cached, 8), ("i_pages", xa, 16)],
    );
    b.structure("page", 64, &[("flags", u64t, 0), ("mapping", ptr, 24)]);
    b.structure("folio", 64, &[("index", u64t, 32)]);
    let en = b.name("pageflags");
    let head = b.name("PG_head");
    let uptodate = b.name("PG_uptodate");
    b.record(&[en, (6 << 24) | 2, 4, head, 3, uptodate, 4]);

    let path = std::env::temp_dir().join(format!(
        "kerneldump_maple_scan_{}_{}",
        std::process::id(),
        now()
    ));
    let mut core = std::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut data = vec![0u8; 16 * PAGE as usize];
    let node = BASE + 0x1000;
    data[(node + 8 + 248 - BASE) as usize] = 2; // mr64.meta.end = 2 -> 3 populated slots
    let mut put = |va: u64, value: u64| {
        let at = (va - BASE) as usize;
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };
    let vma_linked = BASE + 0x3c0;
    let vma_cow = BASE + 0x440;
    let file_linked = BASE + 0x4c0;
    let inode_linked = BASE + 0x540;
    put(TASK1, 42);
    put(TASK1 + 8, 123456);
    put(TASK1 + 16, MM1);
    // Maple leaf node (kind=1 -> (1<<3)|2) holding memfd VMA, linked tmpfs VMA, and COW exec VMA.
    put(MM1, node | (1 << 3) | 2);
    put(node + 8, 0x10fff); // pivot[0]
    put(node + 16, 0x20fff); // pivot[1]
    put(node + 8 + 120, VMA1); // slot[0]
    put(node + 8 + 128, vma_linked); // slot[1]
    put(node + 8 + 136, vma_cow); // slot[2]
    // slot 0: shared unlinked memfd
    put(VMA1, 0x10000);
    put(VMA1 + 8, 0x11000);
    put(VMA1 + 16, MM1);
    put(VMA1 + 24, FILE);
    put(VMA1 + 40, 8);
    // slot 1: shared linked tmpfs (i_nlink = 1 -> excluded)
    put(vma_linked, 0x20000);
    put(vma_linked + 8, 0x21000);
    put(vma_linked + 16, MM1);
    put(vma_linked + 24, file_linked);
    put(vma_linked + 40, 8);
    put(file_linked, inode_linked);
    put(inode_linked, 0x8000);
    put(inode_linked + 8, 1); // i_nlink = 1
    put(inode_linked + 16, 456);
    put(inode_linked + 24, BASE + 0x700);
    // slot 2: private executable COW backing VMA
    put(vma_cow, 0x30000);
    put(vma_cow + 8, 0x31000);
    put(vma_cow + 16, MM1);
    put(vma_cow + 24, FILE);
    put(vma_cow + 32, 0);
    put(vma_cow + 40, 4); // VM_EXEC, !VM_SHARED
    // backing unlinked file/inode
    put(FILE, INODE);
    put(FILE + 8, MAPPING);
    put(INODE, 0x8000);
    put(INODE + 16, 123);
    put(INODE + 24, BASE + 0x700);
    put(INODE + 32, PAGE);
    put(BASE + 0x700, 0x01021994);
    core.write_all(&data).unwrap();
    let segs = [Segment {
        offset: 0,
        va: BASE,
        pa: 0,
        bytes: data.len() as u64,
    }];
    let ram = [(0, data.len() as u64)];
    let mut plan = Resources::default();
    let mut scan = Scan {
        mm_owners: BTreeMap::new(),
        cache: CacheState::default(),
        code_targets: vec![crate::code_pages::CowTarget {
            va: 0x30000,
            file_offset: 0,
            physical: 13 * PAGE,
            inode: 123,
            dev: None,
        }],
        btf: b.finish(),
        live: Live {
            core: &core,
            segs: &segs,
            ram: &ram,
            deadline: now() + 5_000_000_000,
            read_limit: MAX_READ_BYTES,
            read_bytes: Cell::new(0),
            calls: Cell::new(0),
            root: 0,
            levels: 4,
        },
        plan: &mut plan,
        fields: RefCell::new(HashMap::new()),
        vmemmap: BASE + 0x8000,
        page_size: 64,
        files: BTreeSet::new(),
        tables: BTreeSet::new(),
        tasks: 0,
        thread_tasks: BTreeSet::new(),
        fd_refs: 0,
        sockets: 0,
        skbs: 0,
        policy_truncations: 0,
        task_identity: json!({"pid":42}),
        task_checks: vec![],
    };
    scan.scan_mm(TASK1, MM1).unwrap();
    assert_eq!(scan.cache.queued_by_kind, [0, 0, 1, 1]);
    assert_eq!(scan.cache.vma_seeds.len(), 1);
    assert!(scan.cache.vma_seeds.contains(&(MM1, 0x10000)));
    assert_eq!(scan.cache.cow_seen.len(), 1);
    drop(scan);
    drop(core);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn pure_btf_collect_mm_vmas_supports_legacy_mm_rb_fallback() {
    let mut b = TestBtf::new();
    let u64t = b.int("u64", 8);
    let ptr = b.record(&[0, 2 << 24, 0]);
    let rb = b.structure("rb_node", 16, &[("rb_left", ptr, 0), ("rb_right", ptr, 8)]);
    let root = b.structure("rb_root", 8, &[("rb_node", ptr, 0)]);
    b.structure("mm_struct", 8, &[("mm_rb", root, 0)]);
    b.structure("vm_area_struct", 24, &[("vm_rb", rb, 8)]);
    let path = std::env::temp_dir().join(format!(
        "kerneldump_rb_scan_{}_{}",
        std::process::id(),
        now()
    ));
    let mut core = std::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut data = vec![0u8; 4096];
    let mut put = |va: u64, value: u64| {
        let at = (va - BASE) as usize;
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };
    put(MM1, VMA1 + 8);
    put(VMA1 + 16, VMA2 + 8);
    core.write_all(&data).unwrap();
    let segs = [Segment {
        offset: 0,
        va: BASE,
        pa: 0,
        bytes: data.len() as u64,
    }];
    let ram = [(0, data.len() as u64)];
    let mut plan = Resources::default();
    let scan = Scan {
        mm_owners: BTreeMap::new(),
        cache: CacheState::default(),
        code_targets: vec![],
        btf: b.finish(),
        live: Live {
            core: &core,
            segs: &segs,
            ram: &ram,
            deadline: now() + 5_000_000_000,
            read_limit: MAX_READ_BYTES,
            read_bytes: Cell::new(0),
            calls: Cell::new(0),
            root: 0,
            levels: 4,
        },
        plan: &mut plan,
        fields: RefCell::new(HashMap::new()),
        vmemmap: BASE + 0x800,
        page_size: 64,
        files: BTreeSet::new(),
        tables: BTreeSet::new(),
        tasks: 0,
        thread_tasks: BTreeSet::new(),
        fd_refs: 0,
        sockets: 0,
        skbs: 0,
        policy_truncations: 0,
        task_identity: Value::Null,
        task_checks: vec![],
    };
    let vmas = scan.collect_mm_vmas(MM1).unwrap();
    assert_eq!(vmas, vec![VMA1, VMA2]);
    let _ = u64t;
    drop(scan);
    drop(core);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn closed_fd_memfd_resolves_two_owners_and_rechecks_identity() {
    fixture(|scan, core| {
        // No files_struct or fdtable exists in this fixture.
        scan.memfd_vma(TASK1, &seed()).unwrap();
        let reverse = &scan.cache.reverse_observations[0]["vmas"];
        assert_eq!(reverse[0]["host_pids"], json!([42]));
        assert_eq!(reverse[1]["host_pids"], json!([43]));
        assert_eq!(reverse[1]["file_byte_end_exclusive"], PAGE);
        let payload = scan
            .plan
            .evidence
            .iter()
            .find(|e| e.detail["role"] == "file_bytes")
            .unwrap();
        assert_eq!(payload.detail["physical_start"], 12 * PAGE);
        let witness = || {
            scan.plan.witness(0, 16 * PAGE, true, |va, buf| {
                virtual_read(core, scan.live.segs, va, buf)
            })
        };
        assert!(
            witness()
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["same_fields"] == true)
        );
        // A reverse owner execs: the payload's physical page is unchanged.
        core.write_all_at(&(BASE + 0x900).to_le_bytes(), TASK2 + 16 - BASE)
            .unwrap();
        assert!(
            witness()
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["same_fields"] == false)
        );
        let finished = scan.plan.finish();
        assert_eq!(finished["complete"], true);
        assert!(finished["live_drift_count"].as_u64().unwrap() > 0);
    });
}

#[test]
fn stale_maps_inode_or_private_vma_never_retains_payload() {
    fixture(|scan, core| {
        let mut wrong = seed();
        wrong.inode += 1;
        assert!(
            scan.memfd_vma(TASK1, &wrong)
                .unwrap_err()
                .to_string()
                .contains("inode")
        );
        core.write_all_at(&0u64.to_le_bytes(), VMA1 + 40 - BASE)
            .unwrap();
        assert!(scan.memfd_vma(TASK1, &seed()).is_err());
        assert!(scan.plan.evidence.is_empty());
    });
}

#[test]
fn reverse_tree_rejects_cycles_missing_source_and_changed_owner() {
    fixture(|scan, core| {
        assert!(
            scan.reverse_memfd_vmas(MAPPING, BASE + 0x999, &mut vec![])
                .is_err()
        );
        core.write_all_at(&(VMA1 + 48).to_le_bytes(), VMA2 + 48 - BASE)
            .unwrap();
        assert!(
            scan.reverse_memfd_vmas(MAPPING, VMA1, &mut vec![])
                .unwrap_err()
                .to_string()
                .contains("cycle")
        );
        core.write_all_at(&0u64.to_le_bytes(), VMA2 + 48 - BASE)
            .unwrap();
        core.write_all_at(&44u64.to_le_bytes(), TASK2 - BASE)
            .unwrap();
        assert!(
            scan.reverse_memfd_vmas(MAPPING, VMA1, &mut vec![])
                .unwrap_err()
                .to_string()
                .contains("identity")
        );
    });
}

#[test]
fn reverse_unknown_owner_and_private_mapping_are_explicit() {
    fixture(|scan, core| {
        scan.mm_owners.remove(&MM2);
        core.write_all_at(&0u64.to_le_bytes(), VMA2 + 40 - BASE)
            .unwrap();
        core.write_all_at(&1u64.to_le_bytes(), VMA2 + 32 - BASE)
            .unwrap();
        let records = scan.reverse_memfd_vmas(MAPPING, VMA1, &mut vec![]).unwrap();
        assert_eq!(records[1]["host_pids"], json!([]));
        assert_eq!(records[1]["shared"], false);
        assert_eq!(records[1]["file_byte_start"], PAGE);
    });
}

#[test]
fn mm_discovery_is_deferred_deduplicated_and_bounded() {
    fixture(|scan, _| {
        scan.queue_memfd_discovery(TASK1).unwrap();
        scan.queue_memfd_discovery(TASK1).unwrap();
        assert_eq!(scan.cache.maps_jobs.len(), 1);
        scan.live.read_limit = scan.live.read_bytes.get();
        let before = scan.live.calls.get();
        assert!(scan.scan_mm(TASK1, MM1).is_err());
        assert_eq!(scan.live.calls.get(), before);
        scan.live.read_limit = MAX_READ_BYTES;
        scan.live.deadline = 0;
        assert!(scan.scan_mm(TASK1, MM1).is_err());
    });
}

#[test]
fn cache_job_limit_applies_after_pending_jobs_are_drained() {
    fixture(|scan, _| {
        for _ in 0..MAX_JOBS {
            scan.queue_cache(JobKind::Vma {
                task: TASK1,
                seed: seed(),
            });
        }
        scan.cache.jobs.clear();
        scan.queue_cache(JobKind::Vma {
            task: TASK1,
            seed: seed(),
        });
        assert!(scan.cache.jobs.is_empty());
        assert_eq!(scan.cache.omitted, 1);
    });
}

#[test]
fn memfd_above_16mib_retains_sparse_high_offset_via_xarray_tree_walk() {
    // Two-level XArray (shift=6 root -> shift=0 leaves at 0 MiB and 20 MiB):
    // index 0 -> page12 (order 0)
    // index 5120 (20 MiB = (1 << 6) * 80 -> root slot 1 [4096..4160],Wait: 5120 = 1*4096 + 16*64 -> Wait: root shift=12! 5120 >> 12 = 1!
    // Wait: even simpler! shift=12 root -> slot 0 covers [0..4096), slot 1 covers [4096..8192)!
    // Wait: let's build shift=12 root node -> shift=6 mid node? Or shift=12 root -> shift=0? No, 4096 slots in shift=6 is 4096!
    // At shift=6 root node, 64 slots * 64 = 4096 indices (16 MiB). At shift=12 root node, 64 slots * 4096 = 262144 indices (1 GiB)!
    // Under shift=12 root: slot 0 points to shift=0 leaf node (covers 0..64 -> index 0),
    // OR slot 1 covers 4096..8192 -> points to shift=6 node whose slot 16 covers 4096+16*64 = 5120 (20 MiB)!
    // Wait: shift=6 -> shift=0 is ALSO easy: under shift=12 root -> slot 0 -> shift=6 -> ... -> shift=0, AND slot 1 -> shift=6 -> slot 16 -> shift=0 (index 5120 = 20 MiB)!
    fixture(|scan, core| {
        // Need _folio_nr_pages / _nr_pages in TestBtf? Check: fixture() above has PG_head=3, order-0 doesn't read _nr_pages.
        // We can test BOTH order-0 page at index=0 AND order-0 page at index=5120 (20 MiB), plus verify sibling order-0 in memfd!
        let xa_root_12 = BASE + 0x2000;
        let xa_mid_1 = BASE + 0x2800;
        let xa_leaf_0 = BASE + 0x3000;
        let xa_leaf_20m = BASE + 0x3800;
        let page0 = BASE + 0x8000 + 12 * 64;
        let page20 = BASE + 0x8000 + 13 * 64;
        // Grow fake RAM / core to cover BASE + 0x4000? fixture() allocates 16 * PAGE = 64 KiB (0..0x10000), plenty of room!
        for (at, value) in [
            (INODE + 32 - BASE, 32 * 1024 * 1024u64), // 32 MiB file (8,192 pages)
            (MAPPING + 16 - BASE, xa_root_12 + 2),    // i_pages.xa_head -> root node (shift=12)
            // Root (shift=12): slot 0 -> xa_leaf_0 (shift=0, covers 0..64), slot 1 -> xa_mid_1 (shift=6, covers 4096..8192)
            (xa_root_12 - BASE, 12u64),
            (xa_root_12 + 8 - BASE, xa_leaf_0 + 2),
            (xa_root_12 + 8 + 8 - BASE, xa_mid_1 + 2),
            // xa_leaf_0 (shift=0): slot 0 -> page0 (index=0)
            (xa_leaf_0 - BASE, 0u64),
            (xa_leaf_0 + 8 - BASE, page0),
            // xa_mid_1 (shift=6): slot 16 (4096 + 16*64 = 5120 = 20 MiB) -> xa_leaf_20m (shift=0)
            (xa_mid_1 - BASE, 6u64),
            (xa_mid_1 + 8 + 16 * 8 - BASE, xa_leaf_20m + 2),
            // xa_leaf_20m (shift=0): slot 0 (index 5120) -> page20
            (xa_leaf_20m - BASE, 0u64),
            (xa_leaf_20m + 8 - BASE, page20),
            // Initialize page20 fields (flags=PG_uptodate, mapping=MAPPING, folio.index=5120)
            (page20 - BASE, 1u64 << 4),
            (page20 + 24 - BASE, MAPPING),
            (page20 + 32 - BASE, 5120u64),
        ] {
            core.write_all_at(&value.to_le_bytes(), at).unwrap();
        }
        let calls_before = scan.live.calls.get();
        scan.memfd_vma(TASK1, &seed()).unwrap();
        let calls_used = scan.live.calls.get() - calls_before;
        assert_eq!(scan.cache.hits, 2);
        assert!(
            calls_used < 64,
            "expected O(resident) XArray tree walk, got {calls_used} calls"
        );
        let offsets: Vec<u64> = scan
            .plan
            .evidence
            .iter()
            .filter(|e| e.detail["role"] == "file_bytes")
            .map(|e| e.detail["file_offset"].as_u64().unwrap())
            .collect();
        assert_eq!(offsets, vec![0, 20 * 1024 * 1024]);
        let witness = scan.plan.witness(0, 16 * PAGE, true, |va, buf| {
            virtual_read(core, scan.live.segs, va, buf)
        });
        assert!(
            witness
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["same_fields"] == true)
        );
        assert_eq!(scan.cache.summary()["files_truncated_to_prefix"], 0);
    });
}

#[test]
fn linked_tmpfs_is_excluded_by_default_and_retained_when_extended() {
    fixture(|scan, core| {
        let origin = prepare_fd(scan, core);
        core.write_all_at(&1u64.to_le_bytes(), INODE + 8 - BASE)
            .unwrap();
        scan.queue_file_cache(FILE, origin.clone()).unwrap();
        assert_eq!(scan.cache.excluded, 1);
        assert!(scan.cache.jobs.is_empty());
        scan.small_file(FILE, origin.clone()).unwrap();
        assert_eq!(scan.cache.excluded, 2);
        assert!(scan.plan.evidence.is_empty());

        // Enabling extended mode retains linked tmpfs (s_magic = 0x01021994) via both FD and MAP_SHARED VMA,
        // while continuing to exclude disk-backed linked filesystems (e.g. ext4 0xef53).
        scan.cache.extended = true;
        scan.queue_file_cache(FILE, origin.clone()).unwrap();
        assert_eq!(scan.cache.jobs.len(), 1);
        scan.small_file(FILE, origin.clone()).unwrap();
        assert_eq!(scan.cache.hits, 1);
        let fd_item = scan
            .plan
            .evidence
            .iter()
            .find(|e| e.detail["role"] == "file_bytes")
            .unwrap();
        assert_eq!(fd_item.detail["origin"]["kind"], "extended_linked_tmpfs");

        // Linked VMA also works when FD is closed.
        scan.cache.seen.clear();
        scan.memfd_vma(TASK1, &seed()).unwrap();
        assert_eq!(scan.cache.hits, 2);

        // Disk-backed linked inode (ext4 = 0xef53) must remain excluded even in extended mode.
        core.write_all_at(&0xef53u64.to_le_bytes(), BASE + 0x700 - BASE)
            .unwrap();
        scan.small_file(FILE, origin).unwrap();
        assert_eq!(scan.cache.excluded, 3);
    });
}

#[test]
fn full_fd_bucket_does_not_exclude_mapped_only_memfd_jobs() {
    fixture(|scan, _| {
        for _ in 0..MAX_JOBS + 1 {
            scan.queue_cache(JobKind::Fd {
                file: FILE,
                origin: json!({}),
            });
        }
        scan.queue_cache(JobKind::Vma {
            task: TASK1,
            seed: seed(),
        });
        assert_eq!(scan.cache.queued_by_kind, [MAX_JOBS, 0, 1, 0]);
        assert_eq!(scan.cache.omitted, 1);
    });
}

fn prepare_fd(scan: &mut Scan<'_, '_>, core: &File) -> Value {
    for (at, value) in [
        (0x900, BASE + 0xa00),
        (0xa00, 64),
        (0xa08, BASE + 0xb00),
        (0xa10, BASE + 0xc00),
        (0xb00, FILE),
        (0xc00, 1),
    ] {
        core.write_all_at(&value.to_le_bytes(), at).unwrap();
    }
    scan.live.deadline = now() + 5_000_000_000;
    json!({"files":BASE+0x900,"table":BASE+0xa00,"array":BASE+0xb00,"fd":0})
}

#[test]
fn direct_folio_emission_enforces_time_and_read_budget() {
    fixture(|scan, _| {
        let origin = json!({"kind":"test"});
        let ctx = XaWalkCtx {
            file: FILE,
            inode: INODE,
            mapping: MAPPING,
            size: 4 * PAGE,
            max_index: 4,
            origin: &origin,
            slots_offset: 0,
            seen_nodes: BTreeSet::new(),
        };
        let folio = ValidatedFolio {
            page: scan.vmemmap + 12 * scan.page_size,
            first: 0,
            count: 4,
            flags: 0,
            flag_mask: 0,
            checks: vec![],
        };
        scan.live.deadline = 0;
        assert!(scan.emit_folio_range(&ctx, &folio, 0..4).is_err());
        assert!(scan.cache.seen.is_empty());
        assert!(scan.plan.evidence.is_empty());
        scan.live.deadline = now() + 5_000_000_000;
        scan.live.read_bytes.set(scan.live.read_limit);
        assert!(scan.emit_folio_range(&ctx, &folio, 0..4).is_err());
        assert!(scan.plan.evidence.is_empty());
        scan.live.read_bytes.set(0);
        scan.emit_folio_range(&ctx, &folio, 0..4).unwrap();
        assert_eq!(scan.cache.hits, 4);
    });
}

#[test]
fn rejected_folio_page_does_not_poison_duplicate_tracking() {
    fixture(|scan, _| {
        let origin = json!({"kind":"test"});
        let ctx = XaWalkCtx {
            file: FILE,
            inode: INODE,
            mapping: MAPPING,
            size: PAGE,
            max_index: 1,
            origin: &origin,
            slots_offset: 0,
            seen_nodes: BTreeSet::new(),
        };
        let mut folio = ValidatedFolio {
            page: scan.vmemmap + 100 * scan.page_size,
            first: 0,
            count: 1,
            flags: 0,
            flag_mask: 0,
            checks: vec![],
        };
        assert!(scan.emit_folio_range(&ctx, &folio, 0..1).is_err());
        assert!(!scan.cache.seen.contains(&(MAPPING, 0)));
        assert_eq!(scan.cache.hits, 0);
        folio.page = scan.vmemmap + 12 * scan.page_size;
        scan.emit_folio_range(&ctx, &folio, 0..1).unwrap();
        assert_eq!(scan.cache.hits, 1);
        assert_eq!(scan.plan.evidence[0].detail["physical_start"], 12 * PAGE);
    });
}

#[test]
fn cache_fd_validation_ignores_other_allocation_bits_but_detects_target_close() {
    fixture(|scan, core| {
        let origin = prepare_fd(scan, core);
        scan.small_file(FILE, origin).unwrap();
        assert_eq!(scan.cache.hits, 1);
        core.write_all_at(&3u64.to_le_bytes(), 0xc00).unwrap();
        let observed = scan.plan.witness(0, 16 * PAGE, true, |va, data| {
            virtual_read(core, scan.live.segs, va, data)
        });
        assert!(
            observed
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["same_fields"] == true)
        );
        core.write_all_at(&2u64.to_le_bytes(), 0xc00).unwrap();
        let closed = scan.plan.witness(0, 16 * PAGE, true, |va, data| {
            virtual_read(core, scan.live.segs, va, data)
        });
        assert!(
            closed
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["same_fields"] == false)
        );
    });
}

#[test]
fn bad_file_cache_index_does_not_discard_independent_later_page() {
    fixture(|scan, core| {
        let origin = prepare_fd(scan, core);
        let page = BASE + 0x8000 + 12 * 64;
        for (at, value) in [
            (INODE + 32 - BASE, 2 * PAGE),
            (MAPPING + 16 - BASE, BASE + 0x1002),
            (0x1008, 2),
            (0x1010, page),
            (page + 32 - BASE, 1),
        ] {
            core.write_all_at(&value.to_le_bytes(), at).unwrap();
        }
        scan.small_file(FILE, origin).unwrap();
        assert_eq!(scan.cache.hits, 1);
        assert!(
            scan.plan
                .evidence
                .iter()
                .any(|e| e.detail["role"] == "file_bytes" && e.detail["file_offset"] == PAGE)
        );
        let result = scan.plan.finish();
        assert_eq!(result["complete"], false);
        assert!(
            result["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["stage"] == "file_cache_index")
        );
    });
}

struct HookGuard;
impl Drop for HookGuard {
    fn drop(&mut self) {
        crate::resources::set_test_read_hook(None);
    }
}

fn maple_fixture(run: impl FnOnce(&mut Scan<'_, '_>, &File)) {
    let mut b = TestBtf::new();
    let u8t = b.int("u8", 1);
    let u64t = b.int("u64", 8);
    let ptr = b.record(&[0, 2 << 24, 0]);
    let rb = b.structure("rb_node", 16, &[("rb_left", ptr, 0), ("rb_right", ptr, 8)]);
    let root = b.structure("rb_root", 8, &[("rb_node", ptr, 0)]);
    let cached = b.structure("rb_root_cached", 8, &[("rb_root", root, 0)]);
    let shared = b.structure("vma_shared", 16, &[("rb", rb, 0)]);
    b.structure(
        "task_struct",
        24,
        &[("pid", u64t, 0), ("start_time", u64t, 8), ("mm", ptr, 16)],
    );
    let mt = b.structure("maple_tree", 16, &[("ma_root", ptr, 8)]);
    b.structure("mm_struct", 16, &[("mm_mt", mt, 0)]);
    let meta = b.structure("maple_metadata", 2, &[("end", u8t, 0), ("gap", u8t, 1)]);
    let pivots15 = b.record(&[0, 3 << 24, 0, ptr, u64t, 15]);
    let slots16 = b.record(&[0, 3 << 24, 0, ptr, u64t, 16]);
    let pivots9 = b.record(&[0, 3 << 24, 0, ptr, u64t, 9]);
    let slots10 = b.record(&[0, 3 << 24, 0, ptr, u64t, 10]);
    let mr64 = b.structure(
        "maple_range_64",
        256,
        &[
            ("parent", ptr, 0),
            ("pivot", pivots15, 8),
            ("slot", slots16, 128),
            ("meta", meta, 248),
        ],
    );
    let ma64 = b.structure(
        "maple_arange_64",
        248,
        &[
            ("parent", ptr, 0),
            ("pivot", pivots9, 8),
            ("slot", slots10, 80),
            ("gap", slots10, 160),
            ("meta", meta, 240),
        ],
    );
    b.structure(
        "maple_node",
        256,
        &[
            ("parent", ptr, 0),
            ("slot", slots16, 8),
            ("mr64", mr64, 0),
            ("ma64", ma64, 0),
        ],
    );
    b.structure(
        "vm_area_struct",
        64,
        &[
            ("vm_start", u64t, 0),
            ("vm_end", u64t, 8),
            ("vm_mm", ptr, 16),
            ("vm_file", ptr, 24),
            ("vm_pgoff", u64t, 32),
            ("vm_flags", u64t, 40),
            ("shared", shared, 48),
        ],
    );
    b.structure("file", 16, &[("f_inode", ptr, 0), ("f_mapping", ptr, 8)]);
    b.structure("files_struct", 8, &[("fdt", ptr, 0)]);
    b.structure(
        "fdtable",
        24,
        &[("max_fds", u64t, 0), ("fd", ptr, 8), ("open_fds", ptr, 16)],
    );
    b.structure(
        "inode",
        40,
        &[
            ("i_mode", u64t, 0),
            ("i_nlink", u64t, 8),
            ("i_ino", u64t, 16),
            ("i_sb", ptr, 24),
            ("i_size", u64t, 32),
        ],
    );
    b.structure("super_block", 8, &[("s_magic", u64t, 0)]);
    let xa = b.structure("xarray", 8, &[("xa_head", ptr, 0)]);
    let slots = b.record(&[0, 3 << 24, 0, ptr, u64t, 64]);
    b.structure("xa_node", 520, &[("shift", u64t, 0), ("slots", slots, 8)]);
    b.structure(
        "address_space",
        24,
        &[("host", ptr, 0), ("i_mmap", cached, 8), ("i_pages", xa, 16)],
    );
    b.structure("page", 64, &[("flags", u64t, 0), ("mapping", ptr, 24)]);
    b.structure("folio", 64, &[("index", u64t, 32)]);
    let en = b.name("pageflags");
    let head = b.name("PG_head");
    let uptodate = b.name("PG_uptodate");
    b.record(&[en, (6 << 24) | 2, 4, head, 3, uptodate, 4]);
    let path = std::env::temp_dir().join(format!(
        "kerneldump_maple_race_{}_{}",
        std::process::id(),
        now()
    ));
    let mut core = std::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut data = vec![0u8; 16 * PAGE as usize];
    let put = |data: &mut [u8], va: u64, value: u64| {
        let at = (va - BASE) as usize;
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };
    put(&mut data, TASK1, 42);
    put(&mut data, TASK1 + 8, 123456);
    put(&mut data, TASK1 + 16, MM1);
    put(&mut data, VMA1, 0x10000);
    put(&mut data, VMA1 + 8, 0x11000);
    put(&mut data, VMA1 + 16, MM1);
    put(&mut data, VMA1 + 24, FILE);
    put(&mut data, VMA1 + 40, 8);
    put(&mut data, VMA1 + 56, 0);
    put(&mut data, VMA2, 0x20000);
    put(&mut data, VMA2 + 8, 0x21000);
    put(&mut data, VMA2 + 16, MM1);
    put(&mut data, VMA2 + 24, FILE);
    put(&mut data, VMA2 + 40, 8);
    put(&mut data, FILE, INODE);
    put(&mut data, FILE + 8, MAPPING);
    put(&mut data, INODE, 0x8000);
    put(&mut data, INODE + 16, 123);
    put(&mut data, INODE + 24, BASE + 0x700);
    put(&mut data, INODE + 32, PAGE);
    put(&mut data, BASE + 0x700, 0x01021994);
    put(&mut data, MAPPING, INODE);
    put(&mut data, MAPPING + 8, VMA1 + 48);
    let page = BASE + 0x8000 + 12 * 64;
    put(&mut data, MAPPING + 16, page);
    put(&mut data, page + 24, MAPPING);
    core.write_all(&data).unwrap();
    let segs = [Segment {
        offset: 0,
        va: BASE,
        pa: 0,
        bytes: data.len() as u64,
    }];
    let ram = [(0, data.len() as u64)];
    let mut plan = Resources::default();
    let mut scan = Scan {
        mm_owners: BTreeMap::new(),
        cache: CacheState::default(),
        code_targets: vec![],
        btf: b.finish(),
        live: Live {
            core: &core,
            segs: &segs,
            ram: &ram,
            deadline: now() + 5_000_000_000,
            read_limit: MAX_READ_BYTES,
            read_bytes: Cell::new(0),
            calls: Cell::new(0),
            root: 0,
            levels: 4,
        },
        plan: &mut plan,
        fields: RefCell::new(HashMap::new()),
        vmemmap: BASE + 0x8000,
        page_size: 64,
        files: BTreeSet::new(),
        tables: BTreeSet::new(),
        tasks: 0,
        thread_tasks: BTreeSet::new(),
        fd_refs: 0,
        sockets: 0,
        skbs: 0,
        policy_truncations: 0,
        task_identity: json!({"pid":42}),
        task_checks: vec![],
    };
    scan.index_mm_owner(TASK1, 42).unwrap();
    run(&mut scan, &core);
    drop(scan);
    drop(core);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn maple_retired_leaf_with_kernel_pointer_pivot_retries_cleanly() {
    maple_fixture(|scan, core| {
        let leaf_old = BASE + 0x1000;
        let leaf_new = BASE + 0x2000;
        let mt_root = MM1 | 1;
        // Initial root leaf_old holds VMA1 and VMA2.
        core.write_all_at(&((leaf_old | (1 << 3) | 2).to_le_bytes()), MM1 + 8 - BASE)
            .unwrap();
        core.write_all_at(&mt_root.to_le_bytes(), leaf_old - BASE).unwrap();
        core.write_all_at(&0x10fffu64.to_le_bytes(), leaf_old + 8 - BASE)
            .unwrap();
        core.write_all_at(&VMA1.to_le_bytes(), leaf_old + 128 - BASE)
            .unwrap();
        core.write_all_at(&VMA2.to_le_bytes(), leaf_old + 136 - BASE)
            .unwrap();
        core.write_all_at(&[1u8], leaf_old + 248 - BASE).unwrap();

        // Prepare replacement merged leaf_new holding VMA1 only (1-slot root covering [0, u64::MAX]).
        core.write_all_at(&mt_root.to_le_bytes(), leaf_new - BASE).unwrap();
        core.write_all_at(&u64::MAX.to_le_bytes(), leaf_new + 8 - BASE)
            .unwrap();
        core.write_all_at(&VMA1.to_le_bytes(), leaf_new + 128 - BASE)
            .unwrap();
        core.write_all_at(&[0u8], leaf_new + 248 - BASE).unwrap();

        // Simulate Issue #7: after reading before-snapshot of leaf_old, kernel retires leaf_old
        // (parent = leaf_old), overwrites mr64.pivot[0] (rcu_head) with a kernel pointer > hi,
        // and replaces mm_mt.ma_root with leaf_new.
        let core_clone = core.try_clone().unwrap();
        let mut fired = false;
        let _guard = HookGuard;
        crate::resources::set_test_read_hook(Some(Box::new(move |va, n| {
            if !fired && va == leaf_old && n == 256 {
                fired = true;
                core_clone
                    .write_all_at(&leaf_old.to_le_bytes(), leaf_old - BASE)
                    .unwrap();
                core_clone
                    .write_all_at(&0xffff_8880_dead_beefu64.to_le_bytes(), leaf_old + 8 - BASE)
                    .unwrap();
                core_clone
                    .write_all_at(
                        &((leaf_new | (1 << 3) | 2).to_le_bytes()),
                        MM1 + 8 - BASE,
                    )
                    .unwrap();
            }
        })));

        let vmas = scan.collect_mm_vmas(MM1).unwrap();
        assert_eq!(vmas, vec![VMA1]);
    });
}

#[test]
fn maple_inplace_midread_mutation_retries_without_retired_parent() {
    maple_fixture(|scan, core| {
        let leaf = BASE + 0x1000;
        let mt_root = MM1 | 1;
        core.write_all_at(&((leaf | (1 << 3) | 2).to_le_bytes()), MM1 + 8 - BASE)
            .unwrap();
        core.write_all_at(&mt_root.to_le_bytes(), leaf - BASE).unwrap();
        core.write_all_at(&0x10fffu64.to_le_bytes(), leaf + 8 - BASE)
            .unwrap();
        core.write_all_at(&VMA1.to_le_bytes(), leaf + 128 - BASE)
            .unwrap();
        core.write_all_at(&[0u8], leaf + 248 - BASE).unwrap();

        // Mutate pivot[0] and meta.end in-place between before and after without retiring parent.
        let core_clone = core.try_clone().unwrap();
        let mut fired = false;
        let _guard = HookGuard;
        crate::resources::set_test_read_hook(Some(Box::new(move |va, n| {
            if !fired && va == leaf && n == 256 {
                fired = true;
                core_clone
                    .write_all_at(&0x10fffu64.to_le_bytes(), leaf + 8 - BASE)
                    .unwrap();
                core_clone
                    .write_all_at(&VMA2.to_le_bytes(), leaf + 136 - BASE)
                    .unwrap();
                core_clone
                    .write_all_at(&[1u8], leaf + 248 - BASE)
                    .unwrap();
            }
        })));

        let vmas = scan.collect_mm_vmas(MM1).unwrap();
        assert_eq!(vmas, vec![VMA1, VMA2]);
    });
}

#[test]
fn maple_slab_reallocated_child_rejected_and_retried() {
    maple_fixture(|scan, core| {
        let root_node = BASE + 0x1000;
        let child_old = BASE + 0x2000;
        let child_new = BASE + 0x3000;
        let foreign_parent = BASE + 0x4000;
        let foreign_vma = BASE + 0x5000;
        let mt_root = MM1 | 1;

        // Root internal node (kind = 3 -> maple_arange_64) pointing to child_old via mt_mk_node (| 4).
        core.write_all_at(&((root_node | (3 << 3) | 2).to_le_bytes()), MM1 + 8 - BASE)
            .unwrap();
        core.write_all_at(&mt_root.to_le_bytes(), root_node - BASE)
            .unwrap();
        core.write_all_at(&((child_old | (1 << 3) | 4).to_le_bytes()), root_node + 80 - BASE)
            .unwrap();
        core.write_all_at(&[0u8], root_node + 240 - BASE).unwrap();

        // child_old initially belongs to root_node.
        core.write_all_at(&root_node.to_le_bytes(), child_old - BASE)
            .unwrap();
        core.write_all_at(&VMA1.to_le_bytes(), child_old + 128 - BASE)
            .unwrap();
        core.write_all_at(&[0u8], child_old + 248 - BASE).unwrap();

        // child_new belongs to root_node and holds VMA2.
        core.write_all_at(&root_node.to_le_bytes(), child_new - BASE)
            .unwrap();
        core.write_all_at(&VMA2.to_le_bytes(), child_new + 128 - BASE)
            .unwrap();
        core.write_all_at(&[0u8], child_new + 248 - BASE).unwrap();

        // After root_node is read, child_old is SLAB-reallocated to foreign_parent with foreign_vma,
        // and root_node now points to child_new.
        let core_clone = core.try_clone().unwrap();
        let mut fired = false;
        let _guard = HookGuard;
        crate::resources::set_test_read_hook(Some(Box::new(move |va, n| {
            if !fired && va == root_node && n == 256 {
                fired = true;
                core_clone
                    .write_all_at(&foreign_parent.to_le_bytes(), child_old - BASE)
                    .unwrap();
                core_clone
                    .write_all_at(&foreign_vma.to_le_bytes(), child_old + 128 - BASE)
                    .unwrap();
                core_clone
                    .write_all_at(
                        &((child_new | (1 << 3) | 4).to_le_bytes()),
                        root_node + 80 - BASE,
                    )
                    .unwrap();
            }
        })));

        let vmas = scan.collect_mm_vmas(MM1).unwrap();
        assert_eq!(vmas, vec![VMA2]);
        assert!(!vmas.contains(&foreign_vma));
    });
}

#[test]
fn maple_exhausted_retries_record_live_drift_preserving_complete() {
    maple_fixture(|scan, core| {
        let leaf = BASE + 0x1000;
        let mt_root = MM1 | 1;
        core.write_all_at(&((leaf | (1 << 3) | 2).to_le_bytes()), MM1 + 8 - BASE)
            .unwrap();
        core.write_all_at(&mt_root.to_le_bytes(), leaf - BASE).unwrap();
        core.write_all_at(&[0u8], leaf + 248 - BASE).unwrap();

        let core_clone = core.try_clone().unwrap();
        let mut toggle = 0u64;
        let _guard = HookGuard;
        crate::resources::set_test_read_hook(Some(Box::new(move |va, n| {
            if va == leaf && n == 256 {
                toggle ^= 1;
                let piv = if toggle == 1 { 0x10fffu64 } else { 0x11fffu64 };
                core_clone
                    .write_all_at(&piv.to_le_bytes(), leaf + 8 - BASE)
                    .unwrap();
            }
        })));

        scan.queue_memfd_discovery(TASK1).unwrap();
        scan.capture_cache();
        let summary = scan.cache.summary();
        assert_eq!(summary["observations"][0]["outcome"], "live_drift");
        let finished = scan.plan.finish();
        assert_eq!(finished["complete"], true);
        assert_eq!(finished["issue_count"], 0);
        assert_eq!(finished["live_drift_count"], 1);
    });
}

#[test]
fn maple_stably_corrupt_tree_reports_structural_issue() {
    for (setup, expect_err) in [
        (
            (|core: &File, leaf: u64| {
                // pivot[0] > pivot[1] (non-monotonic pivots)
                core.write_all_at(&0x20000u64.to_le_bytes(), leaf + 8 - BASE)
                    .unwrap();
                core.write_all_at(&0x10000u64.to_le_bytes(), leaf + 16 - BASE)
                    .unwrap();
                core.write_all_at(&[2u8], leaf + 248 - BASE).unwrap();
            }) as fn(&File, u64),
            "Maple pivot bounds",
        ),
        (
            |core: &File, leaf: u64| {
                // last == 0 but meta.end == 15 (overlaps mr64.meta at slot[15])
                core.write_all_at(&[15u8], leaf + 248 - BASE).unwrap();
            },
            "Maple slot bounds",
        ),
        (
            |core: &File, leaf: u64| {
                // premature upper == hi in slot 0 of 3-slot node
                core.write_all_at(&u64::MAX.to_le_bytes(), leaf + 8 - BASE)
                    .unwrap();
                core.write_all_at(&[2u8], leaf + 248 - BASE).unwrap();
            },
            "Maple pivot bounds",
        ),
        (
            |core: &File, leaf: u64| {
                // count < max with non-zero mismatched trailing pivot[count - 1] != hi
                core.write_all_at(&0x10fffu64.to_le_bytes(), leaf + 8 - BASE)
                    .unwrap();
                core.write_all_at(&0x20fffu64.to_le_bytes(), leaf + 16 - BASE)
                    .unwrap();
                core.write_all_at(&[1u8], leaf + 248 - BASE).unwrap();
            },
            "Maple pivot bounds",
        ),
    ] {
        maple_fixture(|scan, core| {
            let leaf = BASE + 0x1000;
            let mt_root = MM1 | 1;
            core.write_all_at(&((leaf | (1 << 3) | 2).to_le_bytes()), MM1 + 8 - BASE)
                .unwrap();
            core.write_all_at(&mt_root.to_le_bytes(), leaf - BASE).unwrap();
            setup(core, leaf);
            let calls_before = scan.live.calls.get();
            let err = scan.collect_mm_vmas(MM1).unwrap_err().to_string();
            assert_eq!(err, expect_err);
            // Must fail immediately without burning MAX_MAPLE_RETRIES attempts.
            assert!(scan.live.calls.get() - calls_before <= 6);
        });
    }
}

#[test]
fn vma_at_maple_retries_cleanly_handles_special_entries_and_ignores_ma64_gap() {
    maple_fixture(|scan, core| {
        let leaf_old = BASE + 0x1000;
        let leaf_new = BASE + 0x2000;
        let mt_root = MM1 | 1;
        // 1. Special root entries: XA_ZERO_ENTRY (0x406) and low value entry (0x3) must report absent, not kcore OOB.
        for special in [XA_ZERO_ENTRY, 0x3] {
            core.write_all_at(&special.to_le_bytes(), MM1 + 8 - BASE)
                .unwrap();
            assert_eq!(scan.collect_mm_vmas(MM1).unwrap(), Vec::<u64>::new());
            let mut checks = Vec::new();
            assert_eq!(
                scan.vma_at(MM1, 0x10000, &mut checks)
                    .unwrap_err()
                    .to_string(),
                "COW VMA absent or Maple cycle"
            );
            assert!(checks.is_empty());
        }

        // 2. memfd_vma -> vma_at_maple retires leaf_old mid-lookup and switches to leaf_new:
        //    must succeed without polluting witness checks with leaf_old addresses.
        core.write_all_at(&((leaf_old | (1 << 3) | 2).to_le_bytes()), MM1 + 8 - BASE)
            .unwrap();
        core.write_all_at(&mt_root.to_le_bytes(), leaf_old - BASE).unwrap();
        core.write_all_at(&0x10fffu64.to_le_bytes(), leaf_old + 8 - BASE)
            .unwrap();
        core.write_all_at(&VMA1.to_le_bytes(), leaf_old + 128 - BASE)
            .unwrap();
        core.write_all_at(&[0u8], leaf_old + 248 - BASE).unwrap();

        core.write_all_at(&mt_root.to_le_bytes(), leaf_new - BASE).unwrap();
        core.write_all_at(&0u64.to_le_bytes(), leaf_new + 8 - BASE)
            .unwrap();
        core.write_all_at(&VMA1.to_le_bytes(), leaf_new + 128 - BASE)
            .unwrap();
        core.write_all_at(&[0u8], leaf_new + 248 - BASE).unwrap();

        let core_clone = core.try_clone().unwrap();
        let mut fired = false;
        {
            let _guard = HookGuard;
            crate::resources::set_test_read_hook(Some(Box::new(move |va, n| {
                if !fired && va == leaf_old && n == 256 {
                    fired = true;
                    core_clone
                        .write_all_at(&leaf_old.to_le_bytes(), leaf_old - BASE)
                        .unwrap();
                    core_clone
                        .write_all_at(
                            &0xffff_8880_dead_beefu64.to_le_bytes(),
                            leaf_old + 8 - BASE,
                        )
                        .unwrap();
                    core_clone
                        .write_all_at(
                            &((leaf_new | (1 << 3) | 2).to_le_bytes()),
                            MM1 + 8 - BASE,
                        )
                        .unwrap();
                }
            })));
            scan.memfd_vma(TASK1, &seed()).unwrap();
        }
        let checks = &scan.plan.evidence.iter().find(|e| e.detail["role"] == "file_bytes").unwrap().checks;
        assert!(!checks.iter().any(|c| (leaf_old..leaf_old + 256).contains(&c.address)));
        assert!(checks.iter().any(|c| (leaf_new..leaf_new + 256).contains(&c.address)));
        let witness = scan.plan.witness(0, 16 * PAGE, true, |va, buf| {
            virtual_read(core, scan.live.segs, va, buf)
        });
        assert!(
            witness
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["same_fields"] == true)
        );

        // 3. ma64 gap[0] hint changing between before and after must not fail or trigger retries.
        let arange = BASE + 0x3000;
        core.write_all_at(&((arange | (3 << 3) | 2).to_le_bytes()), MM1 + 8 - BASE)
            .unwrap();
        core.write_all_at(&mt_root.to_le_bytes(), arange - BASE).unwrap();
        core.write_all_at(&((leaf_new | (1 << 3) | 4).to_le_bytes()), arange + 80 - BASE)
            .unwrap();
        core.write_all_at(&arange.to_le_bytes(), leaf_new - BASE).unwrap();
        core.write_all_at(&[0u8], arange + 240 - BASE).unwrap();

        let core_clone2 = core.try_clone().unwrap();
        let mut gap_changed = 0u64;
        let _guard2 = HookGuard;
        crate::resources::set_test_read_hook(Some(Box::new(move |va, n| {
            if va == arange && n == 256 {
                gap_changed += 1;
                core_clone2
                    .write_all_at(&(gap_changed * 4096).to_le_bytes(), arange + 160 - BASE)
                    .unwrap();
            }
        })));
        let calls_before = scan.live.calls.get();
        let vmas = scan.collect_mm_vmas(MM1).unwrap();
        assert_eq!(vmas, vec![VMA1]);
        // Only root + arange (2 reads) + leaf_new (2 reads) + initial ma_root = 5 calls (zero retries).
        assert_eq!(scan.live.calls.get() - calls_before, 5);
    });
}
