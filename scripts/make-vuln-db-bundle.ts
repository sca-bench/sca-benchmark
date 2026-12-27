// 취약점 DB 보관 묶음을 만든다. osv 와 go-vulndb 만 담는다(재배포 조건을 확인한 자료).
//   npx tsx scripts/make-vuln-db-bundle.ts <스냅샷 폴더> <출력 폴더> <회차 YYYY-MM>
// 스냅샷 폴더에는 snapshot.json, go-vulndb/vulndb.zip, osv/osv-scalibr/<생태계>/all.zip 이 있어야 한다.
// 같은 입력이면 같은 바이트가 나온다. 올리지는 않는다.
import path from "node:path";
import { logger } from "../core/log.js";
import { buildBundles } from "../runner/vuln-db-archive.js";

const [snapshot, out, round] = process.argv.slice(2);
if (!snapshot || !out || !/^\d{4}-\d{2}$/.test(round ?? "")) {
  logger.error("usage: npx tsx scripts/make-vuln-db-bundle.ts <snapshot dir> <out dir> <YYYY-MM>");
  process.exit(1);
}
const result = await buildBundles(path.resolve(snapshot), path.resolve(out), round!);
for (const [ecosystem, counts] of Object.entries(result.counts)) logger.info(`${ecosystem}: ${JSON.stringify(counts)}`);
const excluded: Record<string, number> = {};
for (const x of result.excluded) excluded[`${x.ecosystem} ${x.origin}`] = (excluded[`${x.ecosystem} ${x.origin}`] ?? 0) + 1;
logger.info(`판정 밖 출처라서 뺀 항목 ${result.excluded.length}건: ${JSON.stringify(excluded, null, 2)}`);
for (const b of result.bundles) logger.info(`${b.file} ${b.bytes} bytes sha256 ${b.sha256}`);
