const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { runInNewContext } = require('node:vm');

const source = readFileSync(join(__dirname, 'public/assets/quick-start.js'), 'utf8');

function load(writeText) {
  let click;
  const button = { hidden: true, addEventListener: (name, callback) => { if (name === 'click') click = callback; } };
  const command = { textContent: 'npx cqlmatic@latest setup' };
  const status = { textContent: '' };
  const elements = { '.copy-command': button, '#quick-start-command': command, '.copy-status': status };
  runInNewContext(source, {
    document: { querySelector: selector => elements[selector] },
    navigator: { clipboard: writeText ? { writeText } : undefined },
  });
  return { button, status, click };
}

test('copies the visible command and reports clipboard outcomes', async () => {
  let copied;
  const ready = load(text => { copied = text; });
  assert.equal(ready.button.hidden, false);
  await ready.click();
  assert.equal(copied, 'npx cqlmatic@latest setup');
  assert.equal(ready.status.textContent, 'Copied to clipboard.');

  const denied = load(() => { throw new Error('denied'); });
  await denied.click();
  assert.match(denied.status.textContent, /Select the command and copy it/);

  const unavailable = load();
  assert.equal(unavailable.button.hidden, true);
  assert.equal(unavailable.click, undefined);
});

test('landing quick start and workflow guide npx, Windows ZIP, skill reload, optional hooks, and Quick vs Full', () => {
  const html = readFileSync(join(__dirname, 'public/index.html'), 'utf8');
  assert.match(html, /<code id="quick-start-command">npx cqlmatic@latest setup<\/code>/);
  assert.match(html, /outside a .*checkout/i);
  assert.match(html, /Windows x86_64/i);
  assert.match(html, /cqlmatic\.exe/);
  assert.match(html, /no global .*cqlmatic.* command|substitute/i);

  const workflow = html.slice(html.indexOf('<section id="workflow"'), html.indexOf('<section id="requirements"'));
  assert.doesNotMatch(workflow, /<code class="command">cqlmatic\b/);
  assert.match(workflow, /<code class="command">npx cqlmatic@latest setup<\/code>/);
  assert.match(workflow, /<code class="command">npx cqlmatic@latest env inventory<\/code>/);
  assert.match(workflow, /<code class="command">npx cqlmatic@latest status<\/code>/);

  const skillPos = workflow.indexOf('skill install --client CLIENT');
  const reloadPos = workflow.search(/new (?:agent )?session|reload skills/i);
  const inventoryPos = workflow.indexOf('npx cqlmatic@latest env inventory');
  assert.ok(skillPos > 0 && reloadPos > skillPos && reloadPos < inventoryPos,
    'workflow must show skill install and client reload before inventory');
  assert.match(workflow, /setup\/#check-each-search-before-it-runs/);
  assert.doesNotMatch(html, /npx cqlmatic@[^<\n]+ env capture[^<\n]+--install/);
  assert.match(workflow, /capture.*guard.*default|default.*capture.*guard/i);
  assert.match(workflow, /assistant to guide inventory|agent-guided inventory/i);
  assert.match(workflow, /search-all/i);
  assert.match(workflow, /NGSIEM Parsers: READ/);
});

test('README quick start and Try section keep release markers and first-run workflow order intact', () => {
  const readme = readFileSync(join(__dirname, '../README.md'), 'utf8');
  const { version } = JSON.parse(readFileSync(join(__dirname, '../package.json'), 'utf8'));
  const escapedVersion = version.replaceAll('.', '\\.');
  assert.match(readme, /```sh\nnpx cqlmatic@latest setup\n```/);
  assert.match(readme, new RegExp(`### Try v${escapedVersion}\\n`));
  assert.match(readme, new RegExp(`npx cqlmatic@${escapedVersion} setup`));
  assert.match(readme, new RegExp(`cqlmatic-v${escapedVersion}-windows-x86_64\\.zip`));
  for (const pattern of [
    /npx cqlmatic@([0-9]+\.[0-9]+\.[0-9]+)/g,
    /cqlmatic-v([0-9]+\.[0-9]+\.[0-9]+)-windows-x86_64\.zip/g,
    /releases\/tag\/v([0-9]+\.[0-9]+\.[0-9]+)/g,
  ]) {
    for (const match of readme.matchAll(pattern)) {
      assert.equal(match[1], version, `stale version ${match[1]} in README.md`);
    }
  }

  const quickStart = readme.slice(readme.indexOf('**Quick start'), readme.indexOf('## Why CQLmatic'));
  assert.match(quickStart, /outside a CQLmatic source checkout/i);
  assert.match(quickStart, /Windows x86_64/i);
  assert.match(quickStart, /cqlmatic\.exe/);
  assert.match(quickStart, /skill install --client CLIENT/);
  assert.match(quickStart, /new .*session|reload skills/i);
  assert.match(quickStart, /guard/i);
  assert.match(quickStart, /search-all/);
  assert.match(quickStart, /NGSIEM Parsers: READ/);

  const trySection = readme.slice(readme.indexOf(`### Try v${version}`), readme.indexOf('### Start with the environment'));
  assert.doesNotMatch(trySection, /`cqlmatic (?:setup|skill|env|status|generate|check)\b/);

  const npxSkill = trySection.indexOf(`npx cqlmatic@${version} skill install --client CLIENT`);
  assert.ok(trySection.indexOf(`npx cqlmatic@${version} setup`) > npxSkill);
  const npxReload = trySection.slice(npxSkill).search(/new (?:agent )?session|reload skills/i);
  const npxInventory = trySection.indexOf(`npx cqlmatic@${version} env inventory`);
  assert.ok(npxSkill > 0 && npxReload > 0 && npxSkill + npxReload < npxInventory,
    'npx Try sequence must place skill install and client reload before inventory');
  assert.doesNotMatch(trySection, /env capture .*--install/);
  assert.match(trySection, /SETUP.md#check-each-search-before-it-runs/);

  const winStart = trySection.indexOf('For **Windows x86_64**');
  const winSection = trySection.slice(winStart, trySection.indexOf('On Linux,'));
  const winSkill = winSection.indexOf('skill install --client CLIENT');
  const winInventory = winSection.indexOf('env inventory');
  assert.ok(winSection.indexOf('& $Cqlmatic setup') > winSkill);
  assert.ok(winSkill > 0 && winInventory > winSkill,
    'Windows ZIP sequence must place skill install before inventory');
  assert.match(winSection, /\$Cqlmatic\b/);
  assert.match(winSection, /new agent session|reload skills/i);

  const writeSection = readme.slice(readme.indexOf('### Write with the saved map'), readme.indexOf('### Requirements, costs, and limits'));
  assert.match(writeSection, new RegExp(`Replace \`cqlmatic\` below with \`npx cqlmatic@${escapedVersion}\``));
});

test('link-only installs reach agent instructions before the terminal wizard', () => {
  const text = path => readFileSync(join(__dirname, '..', path), 'utf8');
  const pkg = JSON.parse(text('package.json'));
  assert.ok(pkg.files.includes('README.md') && pkg.files.includes('docs/'));
  const guide = 'https://docs.cqlmatic.dev/setup/#install-with-an-agent';
  for (const path of ['README.md', 'site/public/index.html']) {
    const entry = text(path).split('npx cqlmatic@latest setup')[0];
    assert.ok(entry.includes(guide), path);
    assert.match(entry, /install this/i);
    assert.ok(entry.includes("Connect to CrowdStrike's MCP server"), path);
    assert.doesNotMatch(text(path), /Next, choose Quick or Full discovery\./);
  }
  for (const path of ['AGENTS.md', 'docs/README.md']) {
    assert.match(text(path), /SETUP\.md#install-with-an-agent/);
  }
  const steps = text('docs/SETUP.md').split('## Install with an agent\n')[1].split('\n## ')[0];
  const launcher = 'npx cqlmatic@' + pkg.version;
  assert.ok(steps.includes(launcher + ' --version'));
  assert.ok(steps.includes(launcher + ' skill install --client CLIENT'));
  assert.match(steps, /Windows/);
  assert.match(steps, /SKILL\.md/);
  assert.match(steps, /exit (?:code )?`?1`?/i);
  assert.match(steps, /Write a query/);
  assert.ok(steps.includes("Connect to CrowdStrike's MCP server"));
  assert.match(steps, /Set up the CrowdStrike API/);
  assert.match(steps, /status --connections/);
  assert.match(steps, /✅/);
  assert.match(steps, /Done/);
});

test('optional connections separate MCP searches from parser API access and show saved verification status', () => {
  const readme = readFileSync(join(__dirname, '../README.md'), 'utf8');
  const html = readFileSync(join(__dirname, 'public/index.html'), 'utf8');
  const quickStart = readme.slice(readme.indexOf('**Quick start'), readme.indexOf('## Why CQLmatic'));
  const hero = html.slice(html.indexOf('<section class="quick-start"'), html.indexOf('<figure class="hero-benchmark"'));
  for (const [name, content] of [['README', quickStart], ['landing', hero]]) {
    assert.ok(content.includes("Connect to CrowdStrike's MCP server"), name);
    assert.ok(content.includes('Set up the CrowdStrike API'), name);
    assert.match(content, /[Ss]earch data for Quick or Full discovery/);
    assert.match(content, /[Rr]ead parsers for Full discovery/);
    assert.match(content, /optional[\s\S]*saved (?:responses|files)/i);
    assert.match(content, /parser-inventory-is-a-separate-connection|env inventory --setup-key/);
    assert.match(content, /status --connections/);
    assert.match(content, /saved checks|saved checkmarks/i);
    assert.doesNotMatch(content, /✅/);
  }
  assert.match(quickStart, /verified search tool[\s\S]*successful parser (?:API )?read/i);
  assert.match(hero, /<ul>[\s\S]*<li>[\s\S]*Connect to CrowdStrike's MCP server[\s\S]*<\/li>[\s\S]*<li>[\s\S]*Set up the CrowdStrike API[\s\S]*<\/li>/);
  const workflow = html.slice(html.indexOf('<section id="workflow"'), html.indexOf('<section id="requirements"'));
  assert.match(workflow, /<h3>Connect to CrowdStrike's MCP server[\s\S]*<\/li>[\s\S]*<li>[\s\S]*<h3>Set up the CrowdStrike API/);
});

test('parser setup guides keep keys in the user terminal and offer device storage or one-time use', () => {
  for (const path of ['docs/SETUP.md', 'docs/MCP-COMPANION.md', 'integrations/agent/SKILL.md', 'integrations/agent/AGENTS-snippet.md']) {
    const guide = readFileSync(join(__dirname, '..', path), 'utf8');
    for (const text of ['env inventory --setup-key', 'Save on this device', 'Use once', 'Later', 'fetch-parsers-with-saved-key', 'max_pages', 'max_parsers', 'max_seconds']) {
      assert.ok(guide.includes(text), `${path}: missing ${text}`);
    }
    assert.doesNotMatch(guide, /saving creates a local file|Ask only for the saved file path|saves an unencrypted JSON file/);
    assert.match(guide, /same .*--state/);
    assert.match(guide, /Never ask for a secret|Never put .*secret in chat/);
  }
  const setup = readFileSync(join(__dirname, '../docs/SETUP.md'), 'utf8');
  for (const vault of ['macOS Keychain', 'Windows Credential Manager', 'Linux Secret Service']) assert.ok(setup.includes(vault));
  assert.match(setup, /member_cid/);
  assert.match(setup, /no silent fallback/i);
});

test('GitHub installs work when the registry is behind the release', () => {
  const { version } = require('../package.json');
  const setup = readFileSync(join(__dirname, '../docs/SETUP.md'), 'utf8');
  const hash = '#install-from-github';
  assert.ok(setup.includes('## Install from GitHub'));
  assert.ok(setup.includes(`/releases/tag/v${version}`));
  assert.ok(setup.includes(`./cqlmatic-${version}.tgz`));
  assert.ok(setup.includes('SHA256SUMS'));
  for (const file of ['public/index.html', '../README.md', '../RELEASE-NOTES.md']) {
    assert.ok(readFileSync(join(__dirname, file), 'utf8').includes(hash), file);
  }
});

test('the installed README includes its local images in both color schemes', () => {
  const { files } = require('../package.json');
  const readme = readFileSync(join(__dirname, '../README.md'), 'utf8');
  for (const [, path] of readme.matchAll(/(?:src|srcset)="(site\/public\/assets\/[^"]+)"/g)) {
    assert.ok(files.includes(path), path);
  }
});
