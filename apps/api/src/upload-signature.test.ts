import fs from 'node:fs';
import { expect, it, vi } from 'vitest';
import { validateZipFile } from './middleware/upload.js';

it.each(['short', 'exception'])('releases ZIP descriptor before cleanup on %s', async mode => {
  const order: string[] = [];
  // No real descriptor or file. Refuse to pass through to the filesystem.
  const open = vi.spyOn(fs, 'openSync').mockReturnValue(12345);
  try {
    vi.spyOn(fs, 'readSync').mockImplementation(() => {
      if (mode === 'short') return 2;
      throw new Error('read failed');
    });
    vi.spyOn(fs, 'closeSync').mockImplementation(fd => { order.push('close-' + fd); });
    vi.spyOn(fs, 'unlinkSync').mockImplementation(() => { order.push('remove'); });
    const result = await validateZipFile('synthetic.zip');
    expect(result).toBe(false);
    expect(open).toHaveBeenCalledWith('synthetic.zip', 'r');
    expect(order).toEqual(['close-12345', 'remove']);
  } finally { vi.restoreAllMocks(); }
});
