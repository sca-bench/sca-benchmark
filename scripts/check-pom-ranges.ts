// lockfile 이 없는 Java, Android fixture 의 전이 버전이 결정적인지 확인한다(core/scoring-rules.ts 의 PINNED_TRANSITIVE 근거).
// 정답 컴포넌트마다 원본 저장소에서 POM(상위 POM 과 import 한 BOM 포함)과 Gradle 모듈 메타데이터를 받아, 의존성 버전에 범위나
// LATEST, SNAPSHOT 같은 움직이는 값이 있는지 본다. 하나라도 있거나 확인하지 못하면 종료 코드 1 이다. 파일은 저장하지 않는다.
//   NODE_OPTIONS=--use-system-ca npx tsx scripts/check-pom-ranges.ts
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parsePurl } from "../core/normalize.js";
import type { Expected } from "../core/schema.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES = ["android-app", "android-flavor", "java-maven", "maven-scope-mix", "maven-shaded-dependency", "maven-vuln-pinned"];
const REPOS = ["https://repo1.maven.org/maven2", "https://dl.google.com/dl/android/maven2"];
// [1.0] 은 한 버전으로 고정한 것이라 범위가 아니다.
const MOVING = /^[[(].*,.*[\])]$|^(latest|release)\b|-SNAPSHOT$|\+$/i;

const cache = new Map<string, Promise<string | null>>();
/** 저장소를 차례로 찾는다. 어디에도 없으면 null, 받지 못하면 던진다. */
function fetchFile(gav: string, ext: string): Promise<string | null> {
  const key = `${gav}.${ext}`;
  const hit = cache.get(key);
  if (hit) return hit;
  const [g, a, v] = gav.split(":") as [string, string, string];
  const load = async (): Promise<string | null> => {
    for (const repo of REPOS) {
      const res = await fetch(`${repo}/${g.replace(/\./g, "/")}/${a}/${v}/${a}-${v}.${ext}`, { signal: AbortSignal.timeout(20_000) });
      if (res.ok) return res.text();
      if (res.status !== 404) throw new Error(`${key}: HTTP ${res.status}`);
    }
    return null;
  };
  const p = load();
  cache.set(key, p);
  return p;
}

/** 속성. 조건부 프로필(<profiles>)의 속성은 켜졌을 때만 쓰이므로 읽지 않는다. 프로필의 의존성 선언은 아래에서 함께 본다. */
const properties = (xml: string): [string, string][] => (xml.replace(/<profiles>[\s\S]*?<\/profiles>/g, "").match(/<properties>[\s\S]*?<\/properties>/g) ?? [])
  .flatMap((block) => [...block.matchAll(/<([\w.-]+)>\s*([^<]*?)\s*<\/\1>/g)].map((m): [string, string] => [m[1]!, m[2]!]));
const tag = (xml: string, name: string): string | undefined => xml.match(new RegExp(`<${name}>\\s*([^<]*?)\\s*</${name}>`))?.[1];

/** POM 하나의 문제. 상위 POM 과 import 한 BOM 을 따라간다. props 는 아래 POM 이 정한 속성(우선한다). */
async function checkPom(gav: string, props: Map<string, string> = new Map()): Promise<string[]> {
  const raw = await fetchFile(gav, "pom");
  if (raw === null) return [`${gav}: POM 을 찾지 못했다`];
  const xml = raw.replace(/<!--[\s\S]*?-->/g, "").replace(/<build>[\s\S]*?<\/build>/g, "").replace(/<reporting>[\s\S]*?<\/reporting>/g, "");
  const [g, a, v] = gav.split(":") as [string, string, string];
  const own = new Map(props);
  const setProp = (k: string, val: string): void => { if (!own.has(k)) own.set(k, val); };
  for (const [k, val] of [["project.groupId", g], ["project.artifactId", a], ["project.version", v], ["pom.version", v], ["version", v]] as const) setProp(k, val);
  for (const [k, val] of properties(xml)) setProp(k, val);
  const parent = xml.match(/<parent>([\s\S]*?)<\/parent>/)?.[1];
  const problems: string[] = [];
  const parentGav = parent && `${tag(parent, "groupId")}:${tag(parent, "artifactId")}:${tag(parent, "version")}`;
  if (parentGav) {
    setProp("project.parent.version", parentGav.split(":")[2]!);
    // 상위 POM 이 정한 속성을 쓰는 경우를 위해 먼저 모은다.
    for (let up: string | undefined = parentGav; up;) {
      const x: string = (await fetchFile(up, "pom")) ?? "";
      for (const [k, val] of properties(x)) setProp(k, val);
      const next: string | undefined = x.match(/<parent>([\s\S]*?)<\/parent>/)?.[1];
      up = next && `${tag(next, "groupId")}:${tag(next, "artifactId")}:${tag(next, "version")}`;
    }
    problems.push(...await checkPom(parentGav, own));
  }
  const resolve = (s: string): string => { let out = s; for (let i = 0; i < 5; i++) out = out.replace(/\$\{([^}]+)\}/g, (all, k: string) => own.get(k) ?? all); return out; };
  for (const m of xml.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const dep = m[1]!.replace(/<exclusions>[\s\S]*?<\/exclusions>/g, "");
    const version = resolve(tag(dep, "version") ?? "");
    const id = `${resolve(tag(dep, "groupId") ?? "")}:${resolve(tag(dep, "artifactId") ?? "")}:${version}`;
    if (MOVING.test(version)) problems.push(`${gav}: ${id} (scope ${tag(dep, "scope") ?? "compile"}) 의 버전이 고정되지 않았다`);
    else if (version.includes("${")) problems.push(`${gav}: ${id} 의 속성을 풀지 못했다`);
    else if (tag(dep, "scope") === "import") problems.push(...await checkPom(id));
  }
  return problems;
}

/** Gradle 모듈 메타데이터의 의존성과 제약에 있는 움직이는 버전. 메타데이터가 없으면 null. */
async function checkModule(gav: string): Promise<string[] | null> {
  const raw = await fetchFile(gav, "module");
  if (raw === null) return null;
  type Dep = { group?: string; module?: string; version?: Record<string, unknown> };
  const variants = (JSON.parse(raw) as { variants?: { dependencies?: Dep[]; dependencyConstraints?: Dep[] }[] }).variants ?? [];
  return variants.flatMap((x) => [...(x.dependencies ?? []), ...(x.dependencyConstraints ?? [])]).flatMap((d) =>
    ["requires", "strictly", "prefers"].map((k) => d.version?.[k]).filter((v): v is string => typeof v === "string" && MOVING.test(v)).map((v) => `${gav} (module): ${d.group}:${d.module}:${v}`));
}

const byGav = new Map<string, string[]>();
for (const f of FIXTURES) {
  const e = JSON.parse(await readFile(path.join(ROOT, "expected", `${f}.json`), "utf8")) as Expected;
  for (const c of e.components) {
    const p = parsePurl(c.purl)!;
    const gav = `${p.namespace}:${p.name}:${c.version || p.version}`;
    byGav.set(gav, [...(byGav.get(gav) ?? []), f]);
  }
}
const queue = [...byGav.keys()];
const problems = new Set<string>();
let modules = 0;
await Promise.all(Array.from({ length: 8 }, async () => {
  for (let gav = queue.shift(); gav; gav = queue.shift()) {
    try {
      for (const p of await checkPom(gav)) problems.add(p);
      const m = await checkModule(gav);
      if (m) { modules++; for (const p of m) problems.add(p); }
    } catch (e) {
      problems.add(`${gav}: 확인하지 못했다(${(e as Error).message})`);
    }
  }
}));
const total = [...byGav.values()].flat().length;
process.stdout.write(`${[`정답 컴포넌트 ${total}개(서로 다른 것 ${byGav.size}개), POM ${[...cache.keys()].filter((k) => k.endsWith(".pom")).length}개(상위 POM, BOM 포함), Gradle 모듈 메타데이터 ${modules}개`, ...[...problems].sort(), problems.size ? `문제 ${problems.size}건` : "움직이는 버전 없음"].join("\n")}\n`);
if (problems.size) process.exitCode = 1;
