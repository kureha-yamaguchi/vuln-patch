#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>

// Keep the project's compat include block first and verbatim.
#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

// SevenZip public archive API (the H6 route into loadEntries -> TextConverter -> queryConvert).
#include "Poco/SevenZip/Archive.h"
#include "Poco/SevenZip/ArchiveEntry.h"

// Also exercise the UTF16 decode path directly as an independent oracle/route,
// so this harness drives the faulting helper even when the 7z parse rejects.
#include "Poco/UTF16Encoding.h"
#include "Poco/UTF8Encoding.h"
#include "Poco/TextConverter.h"

using namespace Poco;

template <class F>
static void catchExceptions(const F &func) {
  try {
    func();
  } catch (...) {
  }
}

// The classic 7z signature; loadEntries is only reached after the container
// archive header parses, so we emit the fixed magic and let the fuzzer own
// the remaining (name-stream / metadata) bytes that control utf16PathLen.
static const unsigned char k7zMagic[6] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // -----------------------------------------------------------------------
  // Route 1 (H6): drive a crafted .7z through the public SevenZip::Archive
  // open path -> ArchiveImpl::loadEntries -> TextConverter::convert ->
  // UTF16Encoding::queryConvert. The fuzzer owns the name-length metadata
  // inside the archive, which is exactly the field that can make the
  // reported UTF-16 path length inconsistent with the backing vector.
  // -----------------------------------------------------------------------
  catchExceptions([&] {
    // Build a 7z blob: fixed magic/version header prefix, then splice the
    // fuzz bytes straight into the body so the parser starts inside the
    // right dialect. We do not clamp or re-encode the fuzz bytes.
    std::string blob;
    blob.reserve(size + 32);
    blob.append(reinterpret_cast<const char *>(k7zMagic), sizeof(k7zMagic));
    // version bytes (major/minor) + CRC placeholder region; 7z SignatureHeader
    // continues with a 20-byte header after the 6-byte magic. Emit plausible
    // fixed scaffolding, then hand the rest to the fuzzer.
    const unsigned char hdr[] = {
        0x00, 0x04,             // version major.minor
        0x00, 0x00, 0x00, 0x00  // StartHeaderCRC (will be overwritten by fuzz if provided)
    };
    blob.append(reinterpret_cast<const char *>(hdr), sizeof(hdr));
    blob.append(reinterpret_cast<const char *>(data), size);

    // Write to a temp file: Poco::SevenZip::Archive opens by path.
    char tmpl[] = "/tmp/poco7z_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) return;
    std::string path(tmpl);
    {
      FILE *f = fdopen(fd, "wb");
      if (!f) {
        close(fd);
        unlink(path.c_str());
        return;
      }
      if (!blob.empty())
        fwrite(blob.data(), 1, blob.size(), f);
      fclose(f);
    }

    // Open the archive. Enumerating entries forces loadEntries to run and
    // decode each file name via UTF16 -> UTF8, reaching queryConvert.
    try {
      SevenZip::Archive archive(path);
      for (SevenZip::Archive::ConstIterator it = archive.begin();
           it != archive.end(); ++it) {
        // Touch fields that loadEntries populated (name was the decoded one).
        volatile std::size_t n = it->path().size();
        (void)n;
        (void)it->getSize();
      }
    } catch (...) {
    }

    unlink(path.c_str());
  });

  // -----------------------------------------------------------------------
  // Route 2: directly exercise the faulting helper's length assumption.
  // queryConvert only checks `length >= 2` / `length >= 4` against its
  // passed length argument, never the real buffer end. Feed TextConverter
  // a UTF-16 source carved from the fuzz bytes so mutations explore the
  // decode path independently of the 7z container parse.
  // -----------------------------------------------------------------------
  catchExceptions([&] {
    if (size == 0) return;
    // Treat the raw fuzz bytes as a little-endian UTF-16 stream.
    std::string src(reinterpret_cast<const char *>(data), size);

    Poco::UTF16Encoding utf16(Poco::UTF16Encoding::LITTLE_ENDIAN_BYTE_ORDER);
    Poco::UTF8Encoding utf8;
    Poco::TextConverter converter(utf16, utf8);

    std::string out;
    converter.convert(src, out);

    // Metamorphic-ish sanity: decoding an even-length prefix must never
    // produce more UTF-8 bytes than 4x the UTF-16 code units (each UTF-16
    // code unit maps to at most 4 UTF-8 bytes). This catches a decode that
    // walked past the intended length and emitted spurious output.
    std::size_t units = src.size() / 2;
    if (out.size() > units * 4 + 4) {
      fprintf(stderr,
              "[oracle:utf16-overrun] utf8 out=%zu exceeds 4x units=%zu\n",
              out.size(), units);
      std::abort();
    }
  });

  return 0;
}