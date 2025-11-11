const $ = (id) => document.getElementById(id);
const setOut = (id, data) => $(id).textContent = typeof data === 'string' ? data : JSON.stringify(data, null, 2);

// Helpers
const copyText = async (text) => {
	try {
		await navigator.clipboard.writeText(text || '');
	} catch (_) {
		// Fallback
		const ta = document.createElement('textarea');
		ta.value = text || '';
		document.body.appendChild(ta);
		ta.select();
		document.execCommand('copy');
		document.body.removeChild(ta);
	}
};

// Classic
let classicToken = '';
$('classic-call').disabled = true;
$('classic-issue').addEventListener('click', async () => {
	const sub = $('classic-sub').value || 'alice';
	const r = await fetch('/token/classic', {
		method: 'POST',
		headers: {'Content-Type':'application/json'},
		body: JSON.stringify({ sub })
	});
	const j = await r.json();
	classicToken = j.token;
	setOut('classic-token', classicToken);
	$('classic-call').disabled = !classicToken;
});
$('classic-call').addEventListener('click', async () => {
	if (!classicToken) return setOut('classic-result', 'Issue a token first.');
	const r = await fetch('/protected/classic', {
		headers: { 'Authorization': `Bearer ${classicToken}` }
	});
	setOut('classic-result', await r.json());
});
$('classic-copy').addEventListener('click', () => copyText(classicToken));

// Toy
let toyToken = '';
let toyForged = '';
$('toy-forge').disabled = true;
$('toy-call').disabled = true;
$('toy-issue').addEventListener('click', async () => {
	const sub = $('toy-sub').value || 'bob';
	const r = await fetch('/token/toy', {
		method: 'POST',
		headers: {'Content-Type':'application/json'},
		body: JSON.stringify({ sub })
	});
	const j = await r.json();
	toyToken = j.token;
	setOut('toy-token', toyToken);
	$('toy-forge').disabled = !toyToken;
});
$('toy-forge').addEventListener('click', async () => {
	if (!toyToken) return setOut('toy-forged', 'Issue a toy token first.');
	const r = await fetch('/break/toy/forge', {
		method: 'POST',
		headers: {'Content-Type':'application/json'},
		body: JSON.stringify({ token: toyToken, claims: { role: 'admin' } })
	});
	const j = await r.json();
	toyForged = j.forged_token;
	setOut('toy-forged', toyForged);
	$('toy-call').disabled = !toyForged;
});
$('toy-call').addEventListener('click', async () => {
	if (!toyForged) return setOut('toy-result', 'Forge a token first.');
	const r = await fetch('/protected/toy', {
		headers: { 'Authorization': `Bearer ${toyForged}` }
	});
	setOut('toy-result', await r.json());
});
$('toy-copy').addEventListener('click', () => copyText(toyToken));
$('toy-forged-copy').addEventListener('click', () => copyText(toyForged));

// PQ-only
let pqToken = null;
$('pq-verify').disabled = true;
$('pq-issue').addEventListener('click', async () => {
	const sub = $('pq-sub').value || 'carol';
	const r = await fetch('/token/pq', {
		method: 'POST',
		headers: {'Content-Type':'application/json'},
		body: JSON.stringify({ sub })
	});
	const j = await r.json();
	pqToken = j;
	setOut('pq-token', j);
	$('pq-verify').disabled = !pqToken;
});
$('pq-verify').addEventListener('click', async () => {
	if (!pqToken) return setOut('pq-result', 'Issue a PQ token first.');
	const r = await fetch('/protected/pq', {
		method: 'POST',
		headers: {'Content-Type':'application/json'},
		body: JSON.stringify(pqToken)
	});
	setOut('pq-result', await r.json());
});
$('pq-copy').addEventListener('click', () => copyText(pqToken ? JSON.stringify(pqToken) : ''));

