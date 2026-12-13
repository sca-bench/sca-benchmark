# firmware-openwrt

OpenWrt 공식 릴리스의 펌웨어 이미지를 바이트 그대로 둔 fixture 다. 도구가 실제 배포 펌웨어를 풀어(gzip, squashfs) 안에 설치된 패키지 구성을 찾는지 측정한다.

## 이미지 출처

- 파일: `openwrt-25.12.6-x86-64-generic-squashfs-rootfs.img.gz` (6,198,389 바이트)
- 릴리스: OpenWrt 25.12.6 (r33311-981c978eff), 대상 x86/64, 프로필 generic
- 받은 곳: https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/openwrt-25.12.6-x86-64-generic-squashfs-rootfs.img.gz
- SHA256: `c6fe3bdf61c231ba8680b948c4ea0226a4901b3a76bfd58e67a3623bd8e2bf08`

같은 디렉토리의 `sha256sums` 값과 일치하고, `sha256sums.asc` 의 GPG 서명을 OpenWrt Build System (Nitrokey3) 키(지문 8A8BC12F46B836C0F9CDB36F1D53D1877742E911, https://github.com/openwrt/keyring 의 `gpg/0x1D53D1877742E911.asc`)로 검증했다.

## 정답

`truth/firmware-openwrt/derive.sh` 가 고정 컨테이너에서 이미지를 풀어 apk 설치 기록(`/lib/apk/db/installed`)의 패키지 182개를 뽑는다. 정답은 `expected/firmware-openwrt.json` 에 있다.

## 라이선스와 소스

이미지는 GPL-2.0 등 여러 라이선스 구성물의 바이너리 묶음이다. 재배포하는 쪽은 해당 소스를 제공할 의무가 있으며, 이 저장소는 이미지를 변경 없이 두고 대응 소스의 공식 위치를 안내한다.

- 빌드 시스템과 패키지 정의: https://github.com/openwrt/openwrt/tree/v25.12.6 (git.openwrt.org 의 openwrt/openwrt.git, 태그 v25.12.6)
- 패키지 원본 소스 아카이브: https://sources.openwrt.org/
