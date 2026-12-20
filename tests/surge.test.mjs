import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import test from 'node:test';

// Only exercise HTTP routes. Node has no cloudflare:sockets module.
registerHooks({
    resolve(specifier, context, nextResolve) {
        if (specifier === 'cloudflare:sockets') {
            return { url: 'data:text/javascript,export function connect(){throw Error("Unexpected socket")}', shortCircuit: true };
        }
        return nextResolve(specifier, context);
    },
});

const origin = 'https://edge.example';
const id = '2c25e101-12d7-4c58-9d1a-ac62797d0807';
const env = { UUID: id, SUB_PATH: 'private/link', PASSWORD: 'demo-password' };
const requirement = '#!REQUIREMENT CORE_VERSION>=6012000 ';

async function load(file, cdns) {
    let source = await readFile(new URL('../' + file, import.meta.url), 'utf8');
    if (file !== '_worker.js') assert.ok(Buffer.byteLength(source) <= 32 * 1024, file + ' exceeds the Snippets limit');
    // Substitute only the editable settings of the standalone scripts.
    source = source.replace(/yourUUID = '[^']+'/, `yourUUID = '${id}'`);
    if (cdns) source = source.replace(/let cfip = \[[\s\S]*?\];/, `let cfip = ${JSON.stringify(cdns)};`);
    const { default: worker } = await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
    return (path, bindings = env, agent = 'test') =>
        worker.fetch(new Request(origin + path, { headers: { 'User-Agent': agent } }), bindings);
}

function policies(profile) {
    return profile.split('[Proxy]\n')[1].split('\n\n[Proxy Group]')[0].split('\n');
}

for (const [file, types] of [
    ['_worker.js', ['vless', 'trojan']],
    ['snippets.js', ['vless']],
    ['trojan.js', ['trojan']],
    ['xhttp/xhttp.js', ['vless']],
]) {
    const main = file === '_worker.js';
    const path = main ? '/' + env.SUB_PATH : '/sub/' + id;
    const link = path + '?format=surge';
    test(file + ' exposes an updatable profile and an equivalent policy list', async () => {
        const get = await load(file);
        const page = await (await get(main ? '/?password=' + env.PASSWORD : '/' + id)).text();
        assert.ok(page.includes(origin + link));
        assert.match(page, /Surge/);
        const response = await get(link + '&password=unused');
        assert.equal(response.status, 200);
        assert.match(response.headers.get('content-type'), /text\/plain; charset=utf-8/i);
        assert.match(response.headers.get('cache-control'), /no-store/);
        const profile = await response.text();
        assert.equal(profile.split('\n')[0], `#!MANAGED-CONFIG ${origin}${link} interval=86400`);
        assert.match(profile, /\[General\]/);
        assert.match(profile, /Cloudflare = select, Auto, include-all-proxies=true/);
        assert.match(profile, /\[Rule\]\nRULE-SET,LAN,DIRECT,no-resolve\nFINAL,Cloudflare\s*$/);
        assert.doesNotMatch(profile, /unused|demo-password|skip-cert-verify=true|:\/\/sub(link)?\./);
        const lines = policies(profile);
        const list = await (await get(path + '?format=surge-list')).text();
        assert.equal(list, lines.join('\n').replaceAll(requirement, ''));
        const names = new Set();
        for (const line of lines) {
            const [name, spec] = line.replace(requirement, '').split(' = ');
            const [type, server, port, ...fields] = spec.split(', ');
            assert.ok(types.includes(type));
            assert.ok(server && Number(port) > 0);
            assert.ok(fields.includes('sni=edge.example'));
            assert.ok(fields.includes((type === 'vless' ? 'username=' : 'password=') + id));
            assert.equal(line.startsWith(requirement), main && type === 'vless');
            if (type === 'vless') assert.ok(fields.includes('tls=true'));
            if (file === 'xhttp/xhttp.js') {
                assert.match(spec, /xhttp=true, xhttp-mode=stream-one, xhttp-host=edge.example, xhttp-path=\/$/);
            } else {
                assert.match(spec, /ws=true, ws-path=\/\?ed=2560, ws-headers=Host:edge.example$/);
            }
            names.add(name);
        }
        assert.equal(names.size, lines.length);
        const raw = await (await get(path)).text();
        const links = Buffer.from(raw, 'base64').toString().split('\n');
        assert.equal(links.length, lines.length);
        for (const type of types) assert.ok(links.some(uri => uri.startsWith(type + '://' + id + '@')));
        for (const [i, uri] of links.entries()) {
            const node = new URL(uri);
            assert.ok(lines[i].includes(` = ${node.protocol.slice(0, -1)}, ${node.hostname}, ${node.port},`));
        }
        assert.equal(await (await get(path, env, 'Surge/3820')).text(), profile);
        assert.equal(await (await get(path + '?surge')).text(), profile);
        assert.equal(await (await get(path + '?format=base64', env, 'Surge/3820')).text(), raw);
        assert.notEqual((await get('/wrong?format=surge')).status, 200);
    });

    if (file !== 'xhttp/xhttp.js') {
        test(file + ' handles repeated labels, IPv6 and custom ports', async () => {
            const get = await load(file, ['cdn.example#香港', '[2001:db8::1]:8443#香港', '192.0.2.1:2053', '[2001:db8::2]#A,=;\n[Rule]']);
            const lines = policies(await (await get(link)).text());
            assert.equal(lines.length, types.length * 4);
            assert.equal(new Set(lines.map(line => line.split(' = ')[0])).size, lines.length);
            assert.match(lines[0], /香港.* = \w+, cdn.example, 443,/);
            assert.match(lines[1], /香港.* = \w+, 2001:db8::1, 8443,/);
            assert.match(lines[2], /, 192.0.2.1, 2053,/);
            assert.match(lines[3], /, 2001:db8::2, 443,/);
        });
    }
}

test('Worker respects credentials, subscription paths and Trojan flags per request', async () => {
    const get = await load('_worker.js');
    assert.doesNotMatch(await (await get('/?password=wrong')).text(), /format=surge/);
    assert.equal((await get('/' + id + '?format=surge')).status, 404);
    for (const options of [{ DISABLE_TROJAN: 'true' }, { CLOSE_TROJAN: true }]) {
        const bindings = { uuid: id, ...options };
        const profile = await (await get('/' + id + '?format=surge', bindings)).text();
        assert.match(profile, / = vless,/);
        assert.doesNotMatch(profile, /trojan|REQUIREMENT/);
        const raw = await (await get('/' + id, bindings)).text();
        assert.doesNotMatch(Buffer.from(raw, 'base64').toString(), /trojan:/);
    }
    const mixed = await (await get('/new?format=surge', { UUID: id, subpath: 'new', DISABLE_TROJAN: 'false' })).text();
    assert.match(mixed, / = trojan,/);
    assert.match(mixed, / = vless,/);
});

test('XHTTP retains only supported query parameters and rejects invalid SNI', async () => {
    const get = await load('xhttp/xhttp.js');
    const path = '/sub/' + id + '?format=surge';
    const custom = path + '&sni=alt.example&proxyip=relay.example%3A8443';
    const profile = await (await get(custom + '&unused=secret')).text();
    assert.ok(profile.startsWith('#!MANAGED-CONFIG ' + origin + custom + ' '));
    assert.match(profile, /sni=alt.example, .*xhttp-path=\/\?proxyip=relay.example%3A8443/);
    assert.equal((await get(path + '&sni=bad%0A%5BRule%5D')).status, 400);
});
