import { useColor } from '../src/color.ts';
import { runAction } from './run.ts';

const color = useColor(process.env, false);

process.exitCode = await runAction(process.env, process.cwd(), {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  color: { stdout: color, stderr: color },
});
