'use strict';
(function () {
  if (typeof window.uiConfirm === 'function') return;
  let activeClose = null;

  function make(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  window.uiConfirm = function uiConfirm(opts) {
    opts = opts || {};
    if (activeClose) activeClose(false);
    return new Promise((resolve) => {
      const prevFocus = document.activeElement;
      const prevOverflow = document.body.style.overflow;
      let done = false;

      const backdrop = make('div', 'modal-backdrop ui-dialog');
      const card = make('div', 'modal-card');
      card.setAttribute('role', 'dialog');
      card.setAttribute('aria-modal', 'true');
      card.setAttribute('aria-labelledby', 'ui-dialog-title');
      if (opts.lead) card.setAttribute('aria-describedby', 'ui-dialog-lead');

      const head = make('div', 'modal-head');
      const title = make('h3', '', opts.title || '请确认');
      title.id = 'ui-dialog-title';
      head.appendChild(title);
      if (opts.badge) {
        let badgeClass = 'modal-badge';
        if (opts.danger || opts.badgeTone === 'danger') badgeClass += ' danger';
        else if (opts.badgeTone) badgeClass += ' ' + opts.badgeTone;
        head.appendChild(make('span', badgeClass, opts.badge));
      }
      card.appendChild(head);

      if (opts.lead) {
        const lead = make('p', 'modal-lead', opts.lead);
        lead.id = 'ui-dialog-lead';
        card.appendChild(lead);
      }

      if (Array.isArray(opts.steps) && opts.steps.length) {
        const list = make('ol', 'modal-steps');
        opts.steps.forEach((step, idx) => {
          if (!step) return;
          const li = make('li');
          li.appendChild(make('span', 'step-num', String(idx + 1)));
          const body = make('div');
          if (step.title) body.appendChild(make('strong', '', step.title));
          if (step.text) body.appendChild(make('p', '', step.text));
          li.appendChild(body);
          list.appendChild(li);
        });
        card.appendChild(list);
      }

      if (Array.isArray(opts.blocks)) {
        opts.blocks.forEach((block) => {
          if (!block) return;
          const tone = block.tone ? ' ' + block.tone : '';
          const box = make('div', 'modal-block' + tone);
          if (block.title) box.appendChild(make('div', 'modal-block-title', block.title));
          const items = Array.isArray(block.items)
            ? block.items
            : (block.text ? [block.text] : []);
          if (items.length) {
            const ul = make('ul', 'modal-list');
            items.forEach((item) => {
              if (item) ul.appendChild(make('li', '', item));
            });
            box.appendChild(ul);
          }
          card.appendChild(box);
        });
      }

      const notes = Array.isArray(opts.notes) ? opts.notes : (opts.note ? [opts.note] : []);
      notes.forEach((entry) => {
        const note = typeof entry === 'string' ? {text: entry} : entry;
        if (!note || !note.text) return;
        let tone = note.tone ? ' ' + note.tone : '';
        if (!tone && opts.danger) tone = ' danger';
        card.appendChild(make('div', 'modal-note' + tone, note.text));
      });

      const actions = make('div', 'modal-actions');
      const cancelBtn = make('button', 'btn ghost', opts.cancelText || '取消');
      cancelBtn.type = 'button';
      const confirmBtn = make('button', 'btn ' + (opts.danger ? 'danger-solid' : 'primary'), opts.confirmText || '确认');
      confirmBtn.type = 'button';
      actions.appendChild(cancelBtn);
      actions.appendChild(confirmBtn);
      card.appendChild(actions);
      backdrop.appendChild(card);

      const onKey = (e) => {
        if (e.key === 'Escape') {
          e.preventDefault();
          finish(false);
        } else if (e.key === 'Tab') {
          if (e.shiftKey && document.activeElement === cancelBtn) {
            e.preventDefault();
            confirmBtn.focus();
          } else if (!e.shiftKey && document.activeElement === confirmBtn) {
            e.preventDefault();
            cancelBtn.focus();
          }
        }
      };
      const onBackdrop = (e) => {
        if (e.target === backdrop) finish(false);
      };
      const onCancel = () => finish(false);
      const onConfirm = () => finish(true);

      function finish(ok) {
        if (done) return;
        done = true;
        if (activeClose === finish) activeClose = null;
        document.removeEventListener('keydown', onKey, true);
        backdrop.removeEventListener('mousedown', onBackdrop);
        cancelBtn.removeEventListener('click', onCancel);
        confirmBtn.removeEventListener('click', onConfirm);
        if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
        document.body.style.overflow = prevOverflow;
        if (prevFocus && typeof prevFocus.focus === 'function') prevFocus.focus();
        resolve(ok);
      }
      activeClose = finish;

      backdrop.addEventListener('mousedown', onBackdrop);
      cancelBtn.addEventListener('click', onCancel);
      confirmBtn.addEventListener('click', onConfirm);
      document.addEventListener('keydown', onKey, true);
      document.body.style.overflow = 'hidden';
      document.body.appendChild(backdrop);
      cancelBtn.focus();
    });
  };
})();
