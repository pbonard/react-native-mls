import { fromHex, toHex, utf8Decode, utf8Encode } from '../src/bytes';

describe('utf8', () => {
  const samples = [
    '',
    'ascii',
    'héllo',
    '日本語',
    '👋🏽 family 👨‍👩‍👧',
    '\u0000\u007f\u0080߿ࠀ￿',
  ];

  it.each(samples)('round-trips %j like TextEncoder', (s) => {
    const encoded = utf8Encode(s);
    expect(Array.from(encoded)).toEqual(
      Array.from(new TextEncoder().encode(s))
    );
    expect(utf8Decode(encoded)).toBe(s);
  });

  it('replaces invalid sequences', () => {
    const bad = new Uint8Array([
      0x61, 0xc3, 0x28, 0xed, 0xa0, 0x80, 0xff, 0x62,
    ]);
    expect(utf8Decode(bad)).toBe(new TextDecoder().decode(bad));
    expect(utf8Decode(new Uint8Array([0xe2, 0x82]))).toBe(
      new TextDecoder().decode(new Uint8Array([0xe2, 0x82]))
    );
  });

  it('replaces lone surrogates', () => {
    expect(utf8Decode(utf8Encode('a\ud800b'))).toBe('a�b');
  });
});

describe('hex', () => {
  it('round-trips', () => {
    const bytes = new Uint8Array([0, 1, 0xab, 0xff]);
    expect(toHex(bytes)).toBe('0001abff');
    expect(Array.from(fromHex('0001ABff'))).toEqual(Array.from(bytes));
    expect(() => fromHex('abc')).toThrow(TypeError);
  });
});
