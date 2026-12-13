// 1x1 PNG 을 메모리에 쓰고(libpng, 내부에서 zlib 압축) 그 결과를 bzip2 로 다시 압축해 크기를 출력한다.
#include <bzlib.h>
#include <fmt/format.h>
#include <png.h>

#include <vector>

static void write_to_vector(png_structp png, png_bytep data, png_size_t len) {
  auto* out = static_cast<std::vector<unsigned char>*>(png_get_io_ptr(png));
  out->insert(out->end(), data, data + len);
}

static void flush_noop(png_structp) {}

int main() {
  std::vector<unsigned char> png_bytes;
  png_structp png = png_create_write_struct(PNG_LIBPNG_VER_STRING, nullptr, nullptr, nullptr);
  png_infop info = png_create_info_struct(png);
  if (!png || !info || setjmp(png_jmpbuf(png))) return 1;
  png_set_write_fn(png, &png_bytes, write_to_vector, flush_noop);
  png_set_IHDR(png, info, 1, 1, 8, PNG_COLOR_TYPE_RGB, PNG_INTERLACE_NONE,
               PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
  png_write_info(png, info);
  png_byte row[3] = {255, 128, 0};
  png_write_row(png, row);
  png_write_end(png, nullptr);
  png_destroy_write_struct(&png, &info);

  std::vector<char> packed(png_bytes.size() * 2 + 600);
  unsigned int packed_len = static_cast<unsigned int>(packed.size());
  int rc = BZ2_bzBuffToBuffCompress(packed.data(), &packed_len,
                                    reinterpret_cast<char*>(png_bytes.data()),
                                    static_cast<unsigned int>(png_bytes.size()), 9, 0, 0);
  if (rc != BZ_OK) return 1;

  fmt::print("libpng {}: png {} bytes, bzip2 {} bytes\n", png_get_libpng_ver(nullptr),
             png_bytes.size(), packed_len);
  return 0;
}
