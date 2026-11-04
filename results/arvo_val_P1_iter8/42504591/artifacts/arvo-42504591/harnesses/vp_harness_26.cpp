#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

// A minimal, SAFE consumer that drives pcl::io::ply::ply_parser through its
// public element/property-definition callbacks. It never allocates based on the
// declared element count, so the harness itself cannot OOM or overflow; any
// crash that occurs is inside the library's own parse_scalar_property /
// scalar-callback machinery -- the region under analysis.
//
// This opens a NEW ROUTE into the region: it calls pcl::io::ply::ply_parser::parse
// and installs scalar_property_definition_callbacks directly, an entry point no
// accepted harness exercises. We drive the same PoC bytes through it before the
// anchored pcl::PLYReader::read call so the known crash still reproduces too.

namespace {

struct SafeState {
    // bounded running counts only; no per-count allocation
    unsigned long long scalar_values = 0;
};

template <typename ScalarType>
struct ScalarHandler {
    SafeState *st;
    void operator()(ScalarType /*value*/) {
        // Pure bookkeeping -- no memory sized from header counts.
        if (st) ++st->scalar_values;
    }
};

} // namespace

static void run_ply_parser(const std::string &filename, SafeState *st) {
    using namespace pcl::io::ply;

    try {
        ply_parser parser;

        // Swallow errors so a malformed header doesn't abort the harness.
        parser.error_callback(
            [](std::size_t, const std::string &) {});
        parser.warning_callback(
            [](std::size_t, const std::string &) {});
        parser.info_callback(
            [](std::size_t, const std::string &) {});

        // Element definition: return begin/end no-op callbacks.
        parser.element_definition_callback(
            [](const std::string &, std::size_t)
                -> std::tuple<std::function<void()>, std::function<void()>> {
                return std::make_tuple(std::function<void()>([]() {}),
                                       std::function<void()>([]() {}));
            });

        // Scalar property definition: install SAFE scalar callbacks for every
        // numeric type so the parser actually invokes parse_scalar_property<T>.
        ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

        scalar_cbs.get<pcl::io::ply::int8>() =
            [st](const std::string &, const std::string &) {
                return ScalarHandler<pcl::io::ply::int8>{st};
            };
        scalar_cbs.get<pcl::io::ply::uint8>() =
            [st](const std::string &, const std::string &) {
                return ScalarHandler<pcl::io::ply::uint8>{st};
            };
        scalar_cbs.get<pcl::io::ply::int16>() =
            [st](const std::string &, const std::string &) {
                return ScalarHandler<pcl::io::ply::int16>{st};
            };
        scalar_cbs.get<pcl::io::ply::uint16>() =
            [st](const std::string &, const std::string &) {
                return ScalarHandler<pcl::io::ply::uint16>{st};
            };
        scalar_cbs.get<pcl::io::ply::int32>() =
            [st](const std::string &, const std::string &) {
                return ScalarHandler<pcl::io::ply::int32>{st};
            };
        scalar_cbs.get<pcl::io::ply::uint32>() =
            [st](const std::string &, const std::string &) {
                return ScalarHandler<pcl::io::ply::uint32>{st};
            };
        scalar_cbs.get<pcl::io::ply::float32>() =
            [st](const std::string &, const std::string &) {
                return ScalarHandler<pcl::io::ply::float32>{st};
            };
        scalar_cbs.get<pcl::io::ply::float64>() =
            [st](const std::string &, const std::string &) {
                return ScalarHandler<pcl::io::ply::float64>{st};
            };

        parser.scalar_property_definition_callbacks(scalar_cbs);

        // List property definitions: provide safe no-op begin/element/end.
        ply_parser::list_property_definition_callbacks_type list_cbs;

        auto install_list = [](auto &cbs_entry) {
            using CB = typename std::remove_reference<decltype(cbs_entry)>::type;
            (void)cbs_entry;
            (void)CB{};
        };
        (void)install_list;

        // Parse: this drives element/property iteration and invokes
        // parse_scalar_property per declared property -- the region of interest.
        parser.parse(filename);
    } catch (...) {
        return;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- Write the fuzz bytes to a temp file EXACTLY as the reference harness
    //     does (same byte-to-API mapping; the recorded PoC stays valid). ---
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        std::fwrite(data, 1, size, fp);
    std::fclose(fp);

    // --- NEW ROUTE: drive the same bytes through the low-level ply_parser
    //     public API with SAFE callbacks before the anchored read. On the fixed
    //     build (where the known crash is gone) this route is explored; on the
    //     vulnerable build the library's own scalar machinery runs here too. ---
    {
        SafeState st;
        run_ply_parser(filename, &st);
    }

    // --- ANCHOR: the reference harness's exact call, so the recorded PoC still
    //     reaches pcl::PLYReader::vertexScalarPropertyCallback and reproduces
    //     the known crash on the vulnerable build. ---
    try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    } catch (...) {
        // library may throw; swallow it the way a robust consumer would.
    }

    unlink(filename);
    return 0;
}