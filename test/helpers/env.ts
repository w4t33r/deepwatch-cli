import type { Env } from '../../src/types.ts';

/** A user without npm settings: an empty environment falls back to the real home folder and its .npmrc. */
export const NO_SETTINGS: Env = { HOME: '/nowhere/home', npm_config_globalconfig: '/nowhere/npmrc' };
