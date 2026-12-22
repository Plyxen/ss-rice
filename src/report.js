(function () {
  var all = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  function show(id) {
    all('nav button').forEach(function (b) { b.classList.toggle('on', b.dataset.p === id); });
    all('section').forEach(function (s) { s.classList.toggle('on', s.id === id); });
    scrollTo(0, 0);
  }
  all('nav button').forEach(function (b) {
    b.onclick = function () { show(b.dataset.p); try { history.replaceState(null, '', '#p-' + b.dataset.p); } catch (e) { } };
  });
  var h = location.hash.slice(3);
  if (h && document.getElementById(h)) { show(h); }

  // The activity strip: point at a bar to read it, click it or drag over several to list what happened.
  var strip = document.querySelector('.strip'), bars = all('.strip g'), rows = all('#tl tr'), read = document.querySelector('.read'), now = document.querySelector('.now'), hint = read.textContent, pick = document.getElementById('pick');
  var chip = document.querySelector('#timeline .span'), sel = null, from = null, was = null, names = {};
  all('#timeline .chips button').forEach(function (b) { names[b.dataset.f] = b.firstChild.textContent.toLowerCase(); });
  function inside(r, s) { s = s || sel; return +r.dataset.s >= s[0] && +r.dataset.s <= s[1]; }
  function label(s) {
    var a = bars[s[0]].dataset.a, b = bars[s[1]].dataset.b;
    return a + ' - ' + (a.slice(0, 5) === b.slice(0, 5) ? b.slice(6) : b);
  }
  function tell(s) {
    if (!s) { return ''; }
    var n = {}, t = [];
    rows.forEach(function (r) { if (inside(r, s)) { n[r.dataset.k] = (n[r.dataset.k] || 0) + 1; } });
    for (var k in names) { if (n[k]) { t.push(n[k] + ' ' + names[k]); } }
    return label(s) + ': ' + (t.join(', ') || 'nothing recorded');
  }
  function button(text, cls, click) {
    var b = document.createElement('button');
    b.textContent = text; b.className = cls; b.onclick = click;
    return b;
  }
  function mark() { bars.forEach(function (g, i) { g.classList.toggle('on', !!sel && i >= sel[0] && i <= sel[1]); }); read.textContent = tell(sel) || hint; }
  function choose(s) {
    sel = s; mark();
    pick.textContent = ''; pick.hidden = chip.hidden = !sel;
    if (sel) {
      var list = rows.filter(function (r) { return inside(r); }), hits = list.filter(function (r) { return r.classList.contains('hit'); });
      hits.concat(list.filter(function (r) { return !r.classList.contains('hit'); })).slice(0, 10).forEach(function (r) {
        var b = button('', 'ev' + (r.classList.contains('hit') ? ' hit' : ''), function () {
          show('timeline');
          document.querySelector('#timeline .q').value = '';
          document.querySelector('#timeline .chips button').click();
          rows.forEach(function (x) { x.classList.toggle('look', x === r); });
          r.scrollIntoView({ block: 'center' });
        });
        [0, 1, 2].forEach(function (i) { var c = document.createElement('span'); c.textContent = r.cells[i].textContent; b.appendChild(c); });
        pick.appendChild(b);
      });
      if (!list.length) { pick.appendChild(document.createTextNode('nothing recorded in this time')); }
      var p = document.createElement('p');
      if (list.length) { p.appendChild(button('show all ' + list.length + ' in the timeline', 'main', function () { show('timeline'); })); }
      p.appendChild(button('clear', '', function () { choose(null); }));
      pick.appendChild(p);
      chip.textContent = label(sel) + '  \u00d7';
    }
    apply(document.querySelector('#timeline .bar'));
  }
  function at(e) {
    var b = strip.getBoundingClientRect();
    return Math.max(0, Math.min(bars.length - 1, Math.floor((e.clientX - b.left) / b.width * bars.length)));
  }
  strip.onpointerdown = function (e) {
    if (e.button || !e.target.closest('g')) { return; }
    now.textContent = ''; from = at(e); was = sel; sel = [from, from]; mark();
    strip.setPointerCapture(e.pointerId);
    e.preventDefault();
  };
  strip.onpointermove = function (e) {
    if (from === null) { var g = e.target.closest('g'); now.textContent = g ? tell([bars.indexOf(g), bars.indexOf(g)]) : ''; return; }
    var i = at(e); sel = [Math.min(from, i), Math.max(from, i)]; mark();
  };
  strip.onpointerup = function () {
    if (from === null) { return; }
    from = null;
    // A second click on the same bar lets go of it.
    choose(was && was[0] === was[1] && was[0] === sel[0] && was[1] === sel[1] ? null : sel);
  };
  strip.onpointercancel = function () { from = null; choose(was); };
  strip.onpointerleave = function () { now.textContent = ''; };
  bars.forEach(function (g, i) {
    g.onfocus = function () { now.textContent = tell([i, i]); };
    g.onblur = function () { now.textContent = ''; };
    g.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(sel && sel[0] === i && sel[1] === i ? null : [i, i]); } };
  });
  chip.onclick = function () { choose(null); };

  // Chips and the search box filter one list together.
  function apply(bar) {
    var chips = bar.querySelector('.chips'), key = chips.querySelector('.on').dataset.f, q = bar.querySelector('.q').value.toLowerCase();
    all(chips.dataset.list).forEach(function (x) {
      var ok = (!sel || !x.dataset.s || inside(x)) && (!key || (key === 'hit' ? x.classList.contains('hit') : x.getAttribute(chips.dataset.attr) === key));
      x.hidden = !(ok && (!q || x.textContent.toLowerCase().indexOf(q) >= 0));
      x.style.display = x.hidden ? 'none' : '';
    });
  }
  all('.bar').forEach(function (bar) {
    all('.chips button', bar).forEach(function (c) {
      c.onclick = function () { all('.chips button', bar).forEach(function (x) { x.classList.toggle('on', x === c); }); apply(bar); };
    });
    bar.querySelector('.q').oninput = function () { apply(bar); };
  });
  all('[data-go]').forEach(function (b) {
    b.onclick = function () {
      show('findings');
      document.querySelector('#findings .q').value = '';
      document.querySelector('#findings [data-f=' + b.dataset.go + ']').click();
      var one = b.dataset.i && document.getElementById('fl').children[b.dataset.i];
      all('#fl>*').forEach(function (x) { x.classList.toggle('look', x === one); });
      if (one) { if (one.tagName === 'DETAILS') { one.open = true; } one.scrollIntoView({ block: 'center' }); }
    };
  });
  // A click on a column heading sorts by it, a second click turns the order around.
  all('th').forEach(function (th) {
    var col = th.cellIndex, table = th.closest('table'), body = table.tBodies[0];
    // The timeline shows no year, so its time column goes by the order it came in.
    var byOrder = body.id === 'tl' && col === 0;
    all('tr', body).forEach(function (r, i) { r.n = i; });
    th.tabIndex = 0;
    th.title = 'Sort by this column';
    th.onclick = function () {
      var up = th.getAttribute('aria-sort') !== 'ascending', list = all('tr', body);
      list.forEach(function (r) { r.key = byOrder ? -r.n : r.cells[col].textContent; });
      var number = list.every(function (r) { return r.key === '' || isFinite(r.key); });
      list.sort(function (a, b) {
        if (a.key === '' || b.key === '') { return (a.key === '') - (b.key === '') || a.n - b.n; }
        var d = number ? a.key - b.key : a.key.localeCompare(b.key, undefined, { numeric: true, sensitivity: 'base' });
        return (up ? d : -d) || a.n - b.n;
      });
      all('th', table).forEach(function (x) { x.removeAttribute('aria-sort'); });
      th.setAttribute('aria-sort', up ? 'ascending' : 'descending');
      list.forEach(function (r) { body.appendChild(r); });
    };
    th.onkeydown = function (e) { if (e.key === 'Enter') { th.onclick(); } };
  });
  all('[data-rows]').forEach(function (i) {
    i.oninput = function () {
      var q = i.value.toLowerCase();
      all('tbody tr', i.parentNode).forEach(function (r) { r.style.display = r.textContent.toLowerCase().indexOf(q) >= 0 ? '' : 'none'; });
    };
  });
})();
