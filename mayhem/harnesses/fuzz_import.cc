// libFuzzer harness for cherrytree's file importers (File > Import in the GUI).
//
// One source, one binary per importer: build.sh compiles it with -DCT_IMPORTER=<n>. Each binary
// writes the input to a scratch file with the extension that importer's import_file() requires
// and calls the public Ct*Import(er)::import_file(), exactly as CtActions::_import_from_file does.
//
// State kept across inputs: the process-wide CtConfig singleton (read-only here: import_file
// only reads settings from it) and Glib's type system. The scratch file is rewritten per input.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <string>

#include <unistd.h>

#include <glibmm.h>

#include "ct_config.h"
#include "ct_filesystem.h"
#include "ct_imports.h"

#define CT_IMP_HTML 1
#define CT_IMP_MD 2
#define CT_IMP_ZIM 3
#define CT_IMP_TOMBOY 4
#define CT_IMP_PLAINTEXT 5
#define CT_IMP_REDNOTEBOOK 6
#define CT_IMP_NOTECASE 7
#define CT_IMP_TREES 8  // mempad / treepad / indented list, picked by the first byte
#define CT_IMP_LEO 9

#ifndef CT_IMPORTER
#error "define CT_IMPORTER"
#endif

static std::string g_dir;

static int ct_init(int* argc, char*** argv)
{
    const char* tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/tmp";
    std::string tmpl = std::string(tmp) + "/ct_fuzz_XXXXXX";
    char* d = mkdtemp(&tmpl[0]);
    if (!d) abort();
    g_dir = d;
    // CtConfig reads $HOME/.config/cherrytree: point it at an empty private dir so every input
    // sees default settings and nothing outside the scratch dir is read.
    setenv("HOME", g_dir.c_str(), 1);
    setenv("XDG_CONFIG_HOME", (g_dir + "/.config").c_str(), 1);
    if (argc && argv && *argv && (*argv)[0]) fs::register_exe_path_detect_if_portable((*argv)[0]);
    Glib::init();
    (void)CtConfig::GetCtConfig();
    return 0;
}

static std::string write_input(const char* name, const uint8_t* data, size_t size)
{
    std::string path = g_dir + "/" + name;
    FILE* f = fopen(path.c_str(), "wb");
    if (!f) abort();
    if (size && fwrite(data, 1, size, f) != size) abort();
    fclose(f);
    return path;
}

// Concrete importer objects, never deleted through CtImporterInterface* (which has no virtual
// destructor), so the harness itself adds no new/delete mismatch.
template <class Importer>
static int run_import(Importer& imp, const char* name, const uint8_t* data, size_t size)
{
    const std::string path = write_input(name, data, size);
    try {
        std::unique_ptr<CtImportedNode> node = imp.import_file(fs::path{path});
        (void)node;
    }
    // Malformed input is reported by exceptions the GUI catches and shows (CtActions::_import_from_file).
    catch (const Glib::Error&) {}
    catch (const std::exception&) {}
    return 0;
}

static int fuzz_one(const uint8_t* data, size_t size)
{
    CtConfig* cfg = CtConfig::GetCtConfig();
    (void)cfg;
#if CT_IMPORTER == CT_IMP_HTML
    CtHtmlImport imp{cfg};
    return run_import(imp, "input.html", data, size);
#elif CT_IMPORTER == CT_IMP_MD
    CtMDImport imp{cfg};
    return run_import(imp, "input.md", data, size);
#elif CT_IMPORTER == CT_IMP_ZIM
    CtZimImport imp{cfg};
    return run_import(imp, "input.txt", data, size);
#elif CT_IMPORTER == CT_IMP_TOMBOY
    CtTomboyImport imp{cfg};
    return run_import(imp, "input.note", data, size);
#elif CT_IMPORTER == CT_IMP_PLAINTEXT
    CtPlainTextImport imp{cfg};
    return run_import(imp, "input.txt", data, size);
#elif CT_IMPORTER == CT_IMP_REDNOTEBOOK
    CtRedNotebookImporter imp{cfg};
    return run_import(imp, "input.html", data, size);
#elif CT_IMPORTER == CT_IMP_NOTECASE
    CtNoteCaseHTMLImporter imp{cfg};
    return run_import(imp, "input.html", data, size);
#elif CT_IMPORTER == CT_IMP_TREES
    if (size < 1) return -1;
    const uint8_t sel = data[0] % 3;
    if (sel == 0) { CtMempadImporter imp; return run_import(imp, "input.lst", data + 1, size - 1); }
    if (sel == 1) { CtTreepadImporter imp; return run_import(imp, "input.hjt", data + 1, size - 1); }
    CtIndentedListImporter imp;
    return run_import(imp, "input.txt", data + 1, size - 1);
#elif CT_IMPORTER == CT_IMP_LEO
    CtLeoImporter imp;
    return run_import(imp, "input.leo", data, size);
#endif
}

#ifdef CT_FILE_MAIN
// File-input entry (build.sh: -DCT_FILE_MAIN): `<binary> <file>` imports one file and exits.
// Used for the importers whose parser crashes on trivial inputs: rednotebook/notecase on an EMPTY
// file (UBSan, begin()+1 on an empty regex split in ct_parser_html.cc), which libFuzzer always runs
// first, and trees, where every Mempad input with fewer than two NUL-separated strings overflows
// (mem_strs.begin() + 2 in parse_mempad_strings, ct_parser.cc), about a third of all mutations, so
// libFuzzer cannot finish Mayhem's 5-iteration sanity check, and leo, where any <v> element without
// a t attribute is a null dereference (read_leo_vnode, ct_parser.cc), so libFuzzer restarted on
// almost every mutation and the run covered 24 edges. These targets run as file-input targets
// on Mayhem instead. No input is skipped.
#include <fstream>
#include <iterator>
#include <vector>
int main(int argc, char** argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <file>\n", argv[0]); return 2; }
    ct_init(&argc, &argv);
    std::ifstream in(argv[1], std::ios::binary);
    if (!in) { fprintf(stderr, "cannot open %s\n", argv[1]); return 2; }
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return fuzz_one(buf.data(), buf.size());
}
#else
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) { return ct_init(argc, argv); }
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) { return fuzz_one(data, size); }
#endif
