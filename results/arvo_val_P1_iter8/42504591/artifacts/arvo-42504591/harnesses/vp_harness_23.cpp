#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <functional>
#include <unistd.h>

#include <pcl/io/ply/ply_parser.h>

// Route into the region via the real pcl::io::ply::ply_parser, installing
// scalar property *definition* callbacks that return a per-value scalar
// callback (mirroring how ply_to_ply_converter / PLYReader wire the parser).
// This drives parse -> parse_scalar_property<T> -> scalar_property_callback,
// the same call chain whose unchecked write is the root cause. We keep the
// library doing all bookkeeping and only perform bounded writes ourselves so
// the harness itself never OOMs or aborts.

namespace {

struct State {
  // Current element being processed.
  std::size_t declared_count = 0;      // header-declared element count
  std::size_t emitted = 0;             // scalar values emitted for current element
  std::vector<float> sink;             // bounded sink to receive values
  std::size_t sink_cap = 0;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte-to-API mapping: write the raw PoC bytes
  // to a file and hand that file path to the PLY parser unchanged.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply2.%d", (int)getpid());

  {
    std::ofstream ofs(filename, std::ios::binary | std::ios::trunc);
    if (!ofs)
      return 0;
    if (size)
      ofs.write(reinterpret_cast<const char *>(data), (std::streamsize)size);
  }

  State st;

  try {
    pcl::io::ply::ply_parser parser;

    // Silence/collect diagnostics without aborting.
    parser.info_callback([](std::size_t, const std::string &) {});
    parser.warning_callback([](std::size_t, const std::string &) {});
    parser.error_callback([](std::size_t, const std::string &) {});

    // When a new element definition appears, record its declared count and
    // (re)size a bounded sink. Clamp hard so the harness never requests huge
    // memory itself; the library still parses the full declared count.
    parser.element_definition_callback(
        [&st](const std::string & /*name*/, std::size_t count)
            -> std::tuple<std::function<void()>, std::function<void()> > {
          auto begin = [&st, count]() {
            st.declared_count = count;
            st.emitted = 0;
            // Bounded sink: never allocate more than a small fixed cap.
            std::size_t cap = count;
            const std::size_t kMaxSlots = 1u << 16; // 64K floats = 256KB
            if (cap > kMaxSlots)
              cap = kMaxSlots;
            st.sink_cap = cap;
            st.sink.assign(cap, 0.0f);
          };
          auto end = [&st]() {
            st.emitted = 0;
          };
          return std::make_tuple(std::function<void()>(begin),
                                 std::function<void()>(end));
        });

    // Install scalar property definition callbacks for the scalar types the
    // parser can dispatch. Each returns a per-value callback that writes into
    // the bounded sink with an explicit bounds check (so this harness can
    // never itself overflow — any overflow would be inside the library).
    pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

    auto make_float_cb =
        [&st](const std::string & /*el*/, const std::string & /*prop*/) {
          return std::function<void(float)>([&st](float v) {
            std::size_t idx = st.emitted++;
            if (idx < st.sink_cap)
              st.sink[idx] = v;
          });
        };
    auto make_double_cb =
        [&st](const std::string & /*el*/, const std::string & /*prop*/) {
          return std::function<void(double)>([&st](double v) {
            std::size_t idx = st.emitted++;
            if (idx < st.sink_cap)
              st.sink[idx] = static_cast<float>(v);
          });
        };
    auto make_i8_cb =
        [&st](const std::string &, const std::string &) {
          return std::function<void(pcl::io::ply::int8)>(
              [&st](pcl::io::ply::int8 v) {
                std::size_t idx = st.emitted++;
                if (idx < st.sink_cap)
                  st.sink[idx] = static_cast<float>(v);
              });
        };
    auto make_u8_cb =
        [&st](const std::string &, const std::string &) {
          return std::function<void(pcl::io::ply::uint8)>(
              [&st](pcl::io::ply::uint8 v) {
                std::size_t idx = st.emitted++;
                if (idx < st.sink_cap)
                  st.sink[idx] = static_cast<float>(v);
              });
        };
    auto make_i16_cb =
        [&st](const std::string &, const std::string &) {
          return std::function<void(pcl::io::ply::int16)>(
              [&st](pcl::io::ply::int16 v) {
                std::size_t idx = st.emitted++;
                if (idx < st.sink_cap)
                  st.sink[idx] = static_cast<float>(v);
              });
        };
    auto make_u16_cb =
        [&st](const std::string &, const std::string &) {
          return std::function<void(pcl::io::ply::uint16)>(
              [&st](pcl::io::ply::uint16 v) {
                std::size_t idx = st.emitted++;
                if (idx < st.sink_cap)
                  st.sink[idx] = static_cast<float>(v);
              });
        };
    auto make_i32_cb =
        [&st](const std::string &, const std::string &) {
          return std::function<void(pcl::io::ply::int32)>(
              [&st](pcl::io::ply::int32 v) {
                std::size_t idx = st.emitted++;
                if (idx < st.sink_cap)
                  st.sink[idx] = static_cast<float>(v);
              });
        };
    auto make_u32_cb =
        [&st](const std::string &, const std::string &) {
          return std::function<void(pcl::io::ply::uint32)>(
              [&st](pcl::io::ply::uint32 v) {
                std::size_t idx = st.emitted++;
                if (idx < st.sink_cap)
                  st.sink[idx] = static_cast<float>(v);
              });
        };

    // Wire into the callbacks tuple using boost::fusion::at_key, which is how
    // the parser indexes scalar_property_definition_callbacks_type by type.
    boost::fusion::at_key<pcl::io::ply::int8>(scalar_cbs)    = make_i8_cb;
    boost::fusion::at_key<pcl::io::ply::uint8>(scalar_cbs)   = make_u8_cb;
    boost::fusion::at_key<pcl::io::ply::int16>(scalar_cbs)   = make_i16_cb;
    boost::fusion::at_key<pcl::io::ply::uint16>(scalar_cbs)  = make_u16_cb;
    boost::fusion::at_key<pcl::io::ply::int32>(scalar_cbs)   = make_i32_cb;
    boost::fusion::at_key<pcl::io::ply::uint32>(scalar_cbs)  = make_u32_cb;
    boost::fusion::at_key<pcl::io::ply::float32>(scalar_cbs) = make_float_cb;
    boost::fusion::at_key<pcl::io::ply::float64>(scalar_cbs) = make_double_cb;

    parser.scalar_property_definition_callbacks(scalar_cbs);

    // Drive the real parser over the PoC bytes.
    parser.parse(std::string(filename));
  } catch (...) {
    unlink(filename);
    return 0;
  }

  unlink(filename);
  return 0;
}