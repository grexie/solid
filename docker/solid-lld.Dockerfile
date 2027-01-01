# syntax=docker/dockerfile:1.7
# Builds a standalone, statically-linked, zero-dependency multi-flavor `solid-lld` binary
# (ELF, Mach-O, COFF/MinGW) for Linux (`linux/amd64` or `linux/arm64`) with ZERO LLVM
# codegen targets compiled in (~10-14 MB stripped, ~4 MB gzipped).

FROM alpine:3.21 AS builder
RUN apk add --no-cache \
      build-base clang cmake ninja python3 git linux-headers \
      libstdc++-dev llvm-dev || apk add --no-cache \
      build-base clang cmake ninja python3 git linux-headers

ARG LLVM_TAG=llvmorg-19.1.7
WORKDIR /src
RUN git clone --depth 1 --filter=blob:none --sparse --branch "${LLVM_TAG}" \
      https://github.com/llvm/llvm-project.git llvm-project \
    && cd llvm-project \
    && git sparse-checkout set llvm lld cmake third-party libunwind

RUN cmake -G Ninja -S /src/llvm-project/llvm -B /src/build \
      -DCMAKE_BUILD_TYPE=MinSizeRel \
      -DCMAKE_C_COMPILER=clang \
      -DCMAKE_CXX_COMPILER=clang++ \
      -DLLVM_ENABLE_PROJECTS=lld \
      -DLLVM_TARGETS_TO_BUILD="" \
      -DLLVM_INCLUDE_TESTS=OFF \
      -DLLVM_INCLUDE_BENCHMARKS=OFF \
      -DLLVM_INCLUDE_EXAMPLES=OFF \
      -DLLVM_INCLUDE_DOCS=OFF \
      -DLLVM_INCLUDE_UTILS=OFF \
      -DLLVM_ENABLE_ZLIB=OFF \
      -DLLVM_ENABLE_ZSTD=OFF \
      -DLLVM_ENABLE_LIBXML2=OFF \
      -DLLVM_ENABLE_TERMINFO=OFF \
      -DLLVM_ENABLE_BACKTRACES=OFF \
      -DLLVM_ENABLE_UNWIND_TABLES=OFF \
      -DLLVM_LINK_LLVM_DYLIB=OFF \
      -DBUILD_SHARED_LIBS=OFF \
      -DCMAKE_EXE_LINKER_FLAGS="-static" \
    && ninja -C /src/build -j"$(nproc)" lld \
    && strip /src/build/bin/lld \
    && cp /src/build/bin/lld /solid-lld

FROM scratch AS export
COPY --from=builder /solid-lld /solid-lld
