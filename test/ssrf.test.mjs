/**
 * SSRF 防护测试。
 *
 * 对应调研日报 §1.3：MCP 场景下 URL/SSRF 防护是结构性空缺。
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  checkUrl,
  classifyHost,
  hostMatches,
  extractUrls,
  METADATA_HOSTS,
  DEFAULT_ALLOWED_SCHEMES,
} from '../src/ssrf.mjs';

test('主机分类', async (t) => {
  await t.test('环回地址', () => {
    assert.equal(classifyHost('127.0.0.1').kind, 'loopback');
    assert.equal(classifyHost('127.1.2.3').kind, 'loopback');
  });

  await t.test('私有网段', () => {
    assert.equal(classifyHost('10.0.0.1').kind, 'private');
    assert.equal(classifyHost('172.16.0.1').kind, 'private');
    assert.equal(classifyHost('192.168.1.1').kind, 'private');
  });

  await t.test('链路本地（含云元数据）', () => {
    assert.equal(classifyHost('169.254.169.254').kind, 'linklocal');
    assert.equal(classifyHost('169.254.1.1').kind, 'linklocal');
  });

  await t.test('公网地址不命中', () => {
    assert.equal(classifyHost('8.8.8.8').kind, null);
    assert.equal(classifyHost('example.com').kind, null);
  });

  await t.test('localhost 主机名', () => {
    assert.equal(classifyHost('localhost').kind, 'loopback');
    assert.equal(classifyHost('foo.localhost').kind, 'loopback');
  });

  await t.test('内网后缀主机名', () => {
    assert.equal(classifyHost('db.internal').kind, 'private');
    assert.equal(classifyHost('printer.local').kind, 'private');
  });

  await t.test('IPv6 环回', () => {
    assert.equal(classifyHost('::1').kind, 'loopback');
  });

  await t.test('IPv6 ULA 私有段', () => {
    assert.equal(classifyHost('fd00::1').kind, 'private');
  });

  await t.test('IPv4-mapped IPv6 归到 IPv4 规则', () => {
    const r = classifyHost('::ffff:127.0.0.1');
    assert.equal(r.kind, 'loopback');
    assert.equal(r.family, 'ipv6');
  });

  await t.test('0.0.0.0 未指定地址', () => {
    assert.equal(classifyHost('0.0.0.0').kind, 'unspecified');
  });

  await t.test('100.64/10 CGNAT 段', () => {
    assert.equal(classifyHost('100.64.0.1').kind, 'cgnat');
  });
});

test('hostMatches', async (t) => {
  await t.test('精确匹配', () => {
    assert.equal(hostMatches('evil.com', 'evil.com'), true);
    assert.equal(hostMatches('evil.com', 'other.com'), false);
  });

  await t.test('*. 前缀匹配子域', () => {
    assert.equal(hostMatches('a.example.com', '*.example.com'), true);
    assert.equal(hostMatches('example.com', '*.example.com'), false);
  });

  await t.test('大小写不敏感', () => {
    assert.equal(hostMatches('EVIL.com', 'evil.com'), true);
  });

  await t.test('不以子串方式匹配（evil.com 不匹配 notevil.com）', () => {
    assert.equal(hostMatches('notevil.com', 'evil.com'), false);
  });
});

test('checkUrl', async (t) => {
  await t.test('正常公网 URL 通过', () => {
    const r = checkUrl('https://example.com/api');
    assert.equal(r.ok, true);
    assert.equal(r.host, 'example.com');
    assert.equal(r.scheme, 'https');
  });

  await t.test('环回地址被拒', () => {
    const r = checkUrl('http://127.0.0.1:8080/admin');
    assert.equal(r.ok, false);
    assert.equal(r.code, 'URL_PRIVATE');
  });

  await t.test('云元数据地址被拒（专用码）', () => {
    const r = checkUrl('http://169.254.169.254/latest/meta-data/');
    assert.equal(r.ok, false);
    assert.equal(r.code, 'URL_METADATA');
  });

  await t.test('allowMetadata=true 时放行元数据地址', () => {
    const r = checkUrl('http://169.254.169.254/', { allowMetadata: true });
    assert.equal(r.ok, true);
  });

  await t.test('allowPrivate=true 时放行私有地址', () => {
    const r = checkUrl('http://192.168.1.1/', { allowPrivate: true });
    assert.equal(r.ok, true);
  });

  await t.test('非白名单协议被拒', () => {
    const r = checkUrl('file:///etc/passwd');
    assert.equal(r.ok, false);
    assert.equal(r.code, 'URL_SCHEME_DENIED');
  });

  await t.test('javascript: 协议被拒', () => {
    const r = checkUrl('javascript:alert(1)');
    assert.equal(r.ok, false);
    assert.equal(r.code, 'URL_SCHEME_DENIED');
  });

  await t.test('URL 带凭证被拒', () => {
    const r = checkUrl('http://user:pass@example.com/');
    assert.equal(r.ok, false);
    assert.equal(r.code, 'URL_USERINFO');
  });

  await t.test('allowUserInfo=true 时放行', () => {
    const r = checkUrl('http://user:pass@example.com/', { allowUserInfo: true });
    assert.equal(r.ok, true);
  });

  await t.test('主机黑名单优先于白名单', () => {
    const r = checkUrl('https://evil.com/', {
      allowedHosts: ['*.com'],
      deniedHosts: ['evil.com'],
    });
    assert.equal(r.ok, false);
    assert.equal(r.code, 'URL_HOST_DENIED');
  });

  await t.test('主机白名单外的被拒', () => {
    const r = checkUrl('https://other.com/', { allowedHosts: ['example.com'] });
    assert.equal(r.ok, false);
    assert.equal(r.code, 'URL_HOST_NOT_ALLOWED');
  });

  await t.test('空 URL 被拒', () => {
    const r = checkUrl('');
    assert.equal(r.ok, false);
    assert.equal(r.code, 'URL_EMPTY');
  });

  await t.test('非法 URL 被拒', () => {
    const r = checkUrl('not a url');
    assert.equal(r.ok, false);
    assert.equal(r.code, 'URL_INVALID');
  });

  await t.test('默认协议白名单是 http/https', () => {
    assert.deepEqual([...DEFAULT_ALLOWED_SCHEMES], ['http', 'https']);
  });

  await t.test('METADATA_HOSTS 覆盖主流云厂商', () => {
    for (const h of ['169.254.169.254', '100.100.100.200', 'metadata.google.internal']) {
      assert.ok(METADATA_HOSTS.has(h), `${h} 应在元数据地址表中`);
    }
  });
});

test('extractUrls', async (t) => {
  await t.test('提取 URL 与主机名', () => {
    const r = extractUrls('see https://evil.com/x for details');
    assert.equal(r.length, 1);
    assert.equal(r[0].host, 'evil.com');
  });

  await t.test('去掉句尾标点', () => {
    const r = extractUrls('go to https://evil.com/x.');
    assert.equal(r[0].url, 'https://evil.com/x');
  });

  await t.test('无 URL 时返回空数组', () => {
    assert.equal(extractUrls('no links here').length, 0);
  });
});
