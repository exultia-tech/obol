import assert from 'node:assert/strict';
import test from 'node:test';
import { escapeRegExp, formatBytes, generateSecurePassword, safeFuzzyMatch } from '../src/lib/validation.ts';

test('escapeRegExp neutralizes regex metacharacters in search filter', () => {
	assert.equal(escapeRegExp('test.*[a-z]+(1)'), 'test\\.\\*\\[a-z\\]\\+\\(1\\)');
	assert.equal(safeFuzzyMatch('Parquet (Zstd)', '(Zstd)'), true);
	assert.equal(safeFuzzyMatch('Parquet', '[invalid'), false);
});

test('generateSecurePassword produces requested length using CSPRNG', () => {
	const pw1 = generateSecurePassword(32);
	const pw2 = generateSecurePassword(32);
	assert.equal(pw1.length, 32);
	assert.equal(pw2.length, 32);
	assert.notEqual(pw1, pw2);
});

test('formatBytes renders IEC units cleanly', () => {
	assert.equal(formatBytes(0), '0 B');
	assert.equal(formatBytes(1024), '1.00 KiB');
	assert.equal(formatBytes(1024 ** 3), '1.00 GiB');
});
