// 가벼운 로거 — CLI 출력용. console.* 대신 스트림에 직접 쓴다.
export const logger = {
  info: (msg: string): void => void process.stdout.write(`${msg}\n`),
  warn: (msg: string): void => void process.stderr.write(`${msg}\n`),
  error: (msg: string): void => void process.stderr.write(`${msg}\n`),
};
