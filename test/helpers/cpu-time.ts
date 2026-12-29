/**
 * Milliseconds of processor time this process has used. Limits on slow input are measured in it,
 * not in wall time, which grows when other programs keep the processor busy.
 */
export function cpuTime(): number {
  const { user, system } = process.cpuUsage();
  return (user + system) / 1000;
}
