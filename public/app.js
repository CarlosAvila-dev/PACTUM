/* ==========================================================================
   PACTUM — Programmable Escrow & Conditional Settlement Engine
   Frontend Vanilla JS: State-Driven UI · SSE Auto-Reconnect · Dual Capture ·
   <canvas> JPEG 0.75 (<=1024px) · 3D Dolly · Whip-Pan · FLIP · Iris · Cipher
   ========================================================================== */

(() => {
  'use strict';

  const GENESIS_PREV_HASH = '0'.repeat(64);
  const HMAC_WINDOW_SECONDS = 30;
  const ESCROW_TTL_SECONDS = 300;
  const RING_CIRCUMFERENCE = 2 * Math.PI * 100; // r=100 -> 628.3185
  const CIPHER_ALPHABET = '0123456789ABCDEF';
  const VIEW_MODES = ['split', 'emitter', 'provider', 'ledger'];

  const reducedMotionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
  const prefersReducedMotion = () => reducedMotionQuery.matches;

  /* ------------------------------------------------------------------------
     1. Estado Central Reactivo (Single Source of Truth)
     ------------------------------------------------------------------------ */
  const state = {
    viewMode: 'split',
    lastWorkspaceView: 'split',
    deals: [],
    activeDealId: '__new__',
    ledger: [],
    integrityReport: null,
    corruptedIndices: new Set(),
    sseStatus: 'connecting',
    isHandoffDeepLink: false,
    handoffDealParam: null,
    compressedEvidence: null, // { dataUrl, width, height, byteLength }
    isCreatingDeal: false,
    isIssuingCodi: false,
    isAuditingEvidence: false,
    isBurningPass: false,
    isConfirmingNip: false,
    isValidatingQr: false,
    webcamStream: null,
    rotatingPass: null, // { dealId, token, numericCode, windowIndex, qrPayload }
    lastFetchedHmacKey: '',
    offlineDemoMode: false,
  };

  /* ------------------------------------------------------------------------
     2. Referencias DOM
     ------------------------------------------------------------------------ */
  const $ = (id) => document.getElementById(id);

  const dom = {
    sseBadge: $('sse-badge'),
    sseBadgeText: $('sse-badge-text'),
    stepperNodes: Array.from(document.querySelectorAll('#deal-stepper .stepper-node')),
    stepperRails: Array.from(document.querySelectorAll('#deal-stepper .stepper-rail-fill')),

    dealSelector: $('deal-selector'),
    btnNewDeal: $('btn-new-deal'),
    activeDealMeta: $('active-deal-meta'),
    btnCopyDealId: $('btn-copy-deal-id'),
    activeDealIdText: $('active-deal-id-text'),
    activeDealStatePill: $('active-deal-state-pill'),
    btnOpenHandoff: $('btn-open-handoff'),

    handoffBanner: $('handoff-banner'),
    handoffBannerText: $('handoff-banner-text'),
    btnHandoffShowSplit: $('btn-handoff-show-split'),

    cameraStage: $('camera-stage'),
    splitGrid: $('split-grid'),
    panelEmitter: $('panel-emitter'),
    panelProvider: $('panel-provider'),

    // Emisor
    emitterAmount: $('emitter-amount'),
    emitterStageCompose: $('emitter-stage-compose'),
    formCreateDeal: $('form-create-deal'),
    contractPrompt: $('contract-prompt'),
    codiPhone: $('codi-phone'),
    btnCreateDeal: $('btn-create-deal'),
    btnCreateDealLabel: $('btn-create-deal-label'),

    emitterStageContract: $('emitter-stage-contract'),
    dealTitle: $('deal-title'),
    dealRawPrompt: $('deal-raw-prompt'),
    emitterChallengeCode: $('emitter-challenge-code'),
    btnCopyChallengeEmitter: $('btn-copy-challenge-emitter'),
    dealCriteriaList: $('deal-criteria-list'),
    draftCodiActions: $('draft-codi-actions'),
    btnGenerateCodi: $('btn-generate-codi'),

    emitterStageCodi: $('emitter-stage-codi'),
    codiQrCanvas: $('codi-qr-canvas'),
    codiQrImg: $('codi-qr-img'),
    codiChargeId: $('codi-charge-id'),
    codiTtlClock: $('codi-ttl-clock'),
    btnCopyCodiPayload: $('btn-copy-codi-payload'),
    btnSimulateCodi: $('btn-simulate-codi'),

    emitterStageLocked: $('emitter-stage-locked'),
    emitterLockIcon: $('emitter-lock-icon'),
    emitterLockOverline: $('emitter-lock-overline'),
    emitterLockHeadline: $('emitter-lock-headline'),
    emitterLockDescription: $('emitter-lock-description'),
    emitterTtlBox: $('emitter-ttl-box'),
    emitterTtlClock: $('emitter-ttl-clock'),
    emitterTtlBarWrap: $('emitter-ttl-bar-wrap'),
    emitterTtlBar: $('emitter-ttl-bar'),
    emitterAuditSummary: $('emitter-audit-summary'),
    emitterAuditBadge: $('emitter-audit-badge'),
    emitterAuditConfidence: $('emitter-audit-confidence'),
    emitterAuditReasoning: $('emitter-audit-reasoning'),
    emitterHandshakeBox: $('emitter-handshake-box'),
    emitterHandshakeNip: $('emitter-handshake-nip'),
    emitterHandshakeCountdown: $('emitter-handshake-countdown'),
    btnScanProviderQr: $('btn-scan-provider-qr'),
    emitterFulfilledSeal: $('emitter-fulfilled-seal'),
    emitterSealedFolio: $('emitter-sealed-folio'),
    emitterSealedTimestamp: $('emitter-sealed-timestamp'),
    btnFocusProvider: $('btn-focus-provider'),
    btnViewCertificate: $('btn-view-certificate'),
    btnEmitterNewDeal: $('btn-emitter-new-deal'),

    // Receptor
    providerTtlClock: $('provider-ttl-clock'),
    providerStageWaiting: $('provider-stage-waiting'),
    providerWaitingOverline: $('provider-waiting-overline'),
    providerWaitingTitle: $('provider-waiting-title'),
    providerWaitingCopy: $('provider-waiting-copy'),
    providerWaitingHandoff: $('provider-waiting-handoff'),
    waitingHandoffQr: $('waiting-handoff-qr'),
    btnCopyHandoffWaiting: $('btn-copy-handoff-waiting'),

    providerStageCapture: $('provider-stage-capture'),
    providerChallengeCode: $('provider-challenge-code'),
    providerCriteriaList: $('provider-criteria-list'),
    captureControlsGrid: document.querySelector('#provider-stage-capture .capture-controls-grid'),
    captureHandoffStrip: $('capture-handoff-strip'),
    btnCaptureHandoffModal: $('btn-capture-handoff-modal'),
    evidenceCameraInput: $('evidence-camera-input'),
    evidenceFileInput: $('evidence-file-input'),
    btnToggleWebcam: $('btn-toggle-webcam'),
    btnToggleWebcamText: $('btn-toggle-webcam-text'),
    webcamStage: $('webcam-stage'),
    webcamVideo: $('webcam-video'),
    btnSnapWebcam: $('btn-snap-webcam'),
    btnCloseWebcam: $('btn-close-webcam'),

    evidencePreviewStage: $('evidence-preview-stage'),
    evidencePreviewImg: $('evidence-preview-img'),
    laserScannerOverlay: $('laser-scanner-overlay'),
    laserTelemetryText: $('laser-telemetry-text'),
    compressionMeta: $('compression-meta'),
    btnClearEvidence: $('btn-clear-evidence'),
    btnSubmitEvidence: $('btn-submit-evidence'),
    btnSubmitEvidenceText: $('btn-submit-evidence-text'),

    providerRejectionAlert: $('provider-rejection-alert'),
    rejectedConfidence: $('rejected-confidence'),
    rejectedReasoning: $('rejected-reasoning'),

    providerStageReleased: $('provider-stage-released'),
    releasePassStatePill: $('release-pass-state-pill'),
    hmacRingProgress: $('hmac-ring-progress'),
    releaseQrCanvas: $('release-qr-canvas'),
    releaseBurnedSeal: $('release-burned-seal'),
    releaseBurnedFolio: $('release-burned-folio'),
    releaseBurnedTimestamp: $('release-burned-timestamp'),
    hmacCountdownLabel: $('hmac-countdown-label'),
    hmacCountdownText: $('hmac-countdown-text'),
    releaseNumericCode: $('release-numeric-code'),
    releaseHmacShort: $('release-hmac-short'),
    btnCopyHmac: $('btn-copy-hmac'),
    providerAuditConfidence: $('provider-audit-confidence'),
    providerAuditReasoning: $('provider-audit-reasoning'),
    btnOpenActaProvider: $('btn-open-acta-provider'),
    btnVerifyBurnToken: $('btn-verify-burn-token'),
    btnProviderNextDeal: $('btn-provider-next-deal'),
    providerNipForm: $('provider-nip-form'),
    providerNipInput: $('provider-nip-input'),
    btnConfirmNip: $('btn-confirm-nip'),
    providerActiveOrdersBox: $('provider-active-orders-box'),
    providerActiveDealSelect: $('provider-active-deal-select'),

    qrScannerModal: $('qr-scanner-modal'),
    btnCloseQrScanner: $('btn-close-qr-scanner'),
    qrScannerStatus: $('qr-scanner-status'),
    qrScannerVideoWrap: $('qr-scanner-video-wrap'),
    qrScannerVideo: $('qr-scanner-video'),
    qrScannerPayloadInput: $('qr-scanner-payload-input'),
    btnValidateQrPayload: $('btn-validate-qr-payload'),

    providerStageExpired: $('provider-stage-expired'),

    // Tira Ledger & Bóveda FLIP
    ledgerStrip: $('ledger-strip'),
    stripIntegrityPill: $('strip-integrity-pill'),
    stripIntegrityText: $('strip-integrity-text'),
    stripBlockCount: $('strip-block-count'),
    stripLatestPosting: $('strip-latest-posting'),
    stripLatestHash: $('strip-latest-hash'),
    btnCopyStripHash: $('btn-copy-strip-hash'),
    btnExpandLedger: $('btn-expand-ledger'),

    ledgerVault: $('ledger-vault'),
    ledgerVaultCard: $('ledger-vault-card'),
    vaultIntegrityBadge: $('vault-integrity-badge'),
    vaultIntegrityText: $('vault-integrity-text'),
    btnTamperTest: $('btn-tamper-test'),
    btnRestoreLedger: $('btn-restore-ledger'),
    btnCloseLedger: $('btn-close-ledger'),
    vaultTamperBanner: $('vault-tamper-banner'),
    vaultTamperDetail: $('vault-tamper-detail'),
    btnRestoreBanner: $('btn-restore-banner'),
    metricTotalBlocks: $('metric-total-blocks'),
    metricEscrowBalance: $('metric-escrow-balance'),
    metricReleasedTotal: $('metric-released-total'),
    metricZeroSum: $('metric-zero-sum'),
    ledgerEntriesList: $('ledger-entries-list'),

    // Modales
    actaModal: $('acta-modal'),
    btnCloseActa: $('btn-close-acta'),
    actaFolioNumber: $('acta-folio-number'),
    actaAmount: $('acta-amount'),
    actaDealTitle: $('acta-deal-title'),
    actaTimestamp: $('acta-timestamp'),
    actaChallenge: $('acta-challenge'),
    actaConfidence: $('acta-confidence'),
    actaCertificateText: $('acta-certificate-text'),
    actaLedgerHash: $('acta-ledger-hash'),
    btnCopyActaHash: $('btn-copy-acta-hash'),
    btnPrintActa: $('btn-print-acta'),
    btnCopyActaSummary: $('btn-copy-acta-summary'),

    handoffModal: $('handoff-modal'),
    btnCloseHandoff: $('btn-close-handoff'),
    modalHandoffQr: $('modal-handoff-qr'),
    handoffUrlInput: $('handoff-url-input'),
    btnCopyHandoffUrl: $('btn-copy-handoff-url'),
    btnSwitchToProvider: $('btn-switch-to-provider'),

    // Command Deck
    commandDeck: $('command-deck'),
    deckTrack: $('deck-track'),
    deckMagneticDial: $('deck-magnetic-dial'),
    deckButtons: Array.from(document.querySelectorAll('#command-deck .deck-btn')),

    toastRegion: $('toast-region'),
  };

  /* ------------------------------------------------------------------------
     3. Utilidades de Formato, Moneda Entera en Centavos y Criptografía
     ------------------------------------------------------------------------ */
  function formatCentsMxn(amountCents) {
    const safeCents = Number.isFinite(amountCents) ? Math.trunc(amountCents) : 0;
    const sign = safeCents < 0 ? '-' : '';
    const abs = Math.abs(safeCents);
    const pesos = Math.floor(abs / 100);
    const cents = String(abs % 100).padStart(2, '0');
    const formattedPesos = pesos.toLocaleString('es-MX');
    return `${sign}$${formattedPesos}.${cents}`;
  }

  function truncateHash(rawHash) {
    if (!rawHash || typeof rawHash !== 'string') {
      return '0x0000...0000';
    }
    const clean = rawHash.startsWith('0x') ? rawHash.slice(2) : rawHash;
    if (clean.length <= 10) {
      return `0x${clean}`;
    }
    return `0x${clean.slice(0, 4)}...${clean.slice(-4)}`;
  }

  function formatConfidence(rawConfidence) {
    if (typeof rawConfidence !== 'number' || Number.isNaN(rawConfidence)) {
      return '—';
    }
    const pct = rawConfidence <= 1 ? Math.round(rawConfidence * 100) : Math.round(rawConfidence);
    return `${Math.max(0, Math.min(100, pct))}%`;
  }

  function formatStateLabel(dealState) {
    const labels = {
      DRAFT: 'DRAFT · BORRADOR',
      AWAITING_CODI: 'AWAITING_CODI · COBRO ACTIVO',
      FUNDS_LOCKED: 'FUNDS_LOCKED · EN CUSTODIA',
      EVIDENCE_SUBMITTED: 'AUDITANDO VISIÓN IA',
      READY_FOR_HANDSHAKE: 'READY_FOR_HANDSHAKE · DOBLE CANDADO',
      FULFILLED: 'FULFILLED · ENTREGADO Y SELLADO',
      VERIFIED_RELEASED: 'VERIFIED_RELEASED · LIQUIDADO',
      REJECTED: 'REJECTED · EVIDENCIA RECHAZADA',
      EXPIRED: 'EXPIRED · TTL AGOTADO',
    };
    return labels[dealState] || dealState || 'DRAFT';
  }

  function formatSecondsClock(totalSeconds) {
    const clamped = Math.max(0, Math.ceil(totalSeconds));
    const mins = String(Math.floor(clamped / 60)).padStart(2, '0');
    const secs = String(clamped % 60).padStart(2, '0');
    return `${mins}:${secs}`;
  }

  async function copyToClipboard(text, label = 'Valor copiado al portapapeles') {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      showToast(label, 'verified');
    } catch {
      const helper = document.createElement('textarea');
      helper.value = text;
      helper.style.position = 'fixed';
      helper.style.opacity = '0';
      document.body.appendChild(helper);
      helper.select();
      document.execCommand('copy');
      helper.remove();
      showToast(label, 'verified');
    }
  }

  function showToast(message, tone = 'default') {
    if (!dom.toastRegion) return;
    const item = document.createElement('div');
    item.className = 'toast-item';
    item.dataset.tone = tone;

    const dot = document.createElement('span');
    dot.className =
      tone === 'verified'
        ? 'status-orb status-orb--verified'
        : tone === 'alert'
          ? 'status-orb status-orb--alert'
          : 'status-orb status-orb--violet';
    dot.style.width = '9px';
    dot.style.height = '9px';

    const span = document.createElement('span');
    span.textContent = message;

    item.append(dot, span);
    dom.toastRegion.appendChild(item);

    window.setTimeout(() => {
      item.style.opacity = '0';
      item.style.transform = 'translate3d(0, -6px, 0)';
      item.style.transition = 'opacity 180ms ease, transform 180ms ease';
      window.setTimeout(() => item.remove(), 200);
    }, 3400);
  }

  /* ------------------------------------------------------------------------
     4. Motion (e): Cipher Scrambler de 220ms en Tokens y Hashes
     ------------------------------------------------------------------------ */
  const activeScramblers = new WeakMap();

  function scrambleText(element, finalValue, durationMs = 220, force = false) {
    if (!element) return;
    const target = String(finalValue ?? '');
    if (!force && element.dataset.cipherTarget === target) {
      if (element.textContent !== target && !activeScramblers.has(element)) {
        element.textContent = target;
      }
      return;
    }
    element.dataset.cipherTarget = target;

    const prevRaf = activeScramblers.get(element);
    if (prevRaf) {
      cancelAnimationFrame(prevRaf);
      activeScramblers.delete(element);
    }

    if (prefersReducedMotion() || target.length === 0) {
      element.textContent = target;
      return;
    }

    const start = performance.now();
    const preserveIndex = (idx, ch) => {
      if (idx === 0 && target.startsWith('0x')) return true;
      if (idx === 1 && target.startsWith('0x')) return true;
      return ch === '.' || ch === '-' || ch === ' ' || ch === ':' || ch === '$' || ch === '…';
    };

    const tick = (now) => {
      const elapsed = now - start;
      const progress = Math.min(1, elapsed / durationMs);
      const lockedCount = Math.floor(progress * target.length);

      let out = '';
      for (let i = 0; i < target.length; i += 1) {
        const ch = target[i];
        if (i < lockedCount || preserveIndex(i, ch)) {
          out += ch;
        } else {
          out += CIPHER_ALPHABET[Math.floor(Math.random() * CIPHER_ALPHABET.length)];
        }
      }
      element.textContent = out;

      if (progress < 1) {
        const id = requestAnimationFrame(tick);
        activeScramblers.set(element, id);
      } else {
        element.textContent = target;
        activeScramblers.delete(element);
      }
    };

    const rafId = requestAnimationFrame(tick);
    activeScramblers.set(element, rafId);
  }

  /* ------------------------------------------------------------------------
     5. Motion (a), (b), (c), (d): Dolly 3D, Whip-Pan 180ms, FLIP, Iris Mask
     ------------------------------------------------------------------------ */
  let whipPanTimer = null;

  function triggerWhipPan(direction = 'right') {
    if (prefersReducedMotion() || !dom.cameraStage) return;
    dom.cameraStage.classList.remove('is-whip-panning-right', 'is-whip-panning-left');
    if (whipPanTimer) {
      clearTimeout(whipPanTimer);
    }
    // Forzar reflow para reiniciar animación de 180ms limpia
    void dom.cameraStage.offsetWidth;
    const cls = direction === 'left' ? 'is-whip-panning-left' : 'is-whip-panning-right';
    dom.cameraStage.classList.add(cls);
    whipPanTimer = window.setTimeout(() => {
      dom.cameraStage.classList.remove('is-whip-panning-right', 'is-whip-panning-left');
      whipPanTimer = null;
    }, 185);
  }

  function triggerIrisReveal() {
    if (prefersReducedMotion()) return;
    [dom.emitterStageLocked, dom.providerStageCapture].forEach((el) => {
      if (!el) return;
      el.classList.remove('is-iris-revealing');
      void el.offsetWidth;
      el.classList.add('is-iris-revealing');
      window.setTimeout(() => {
        el.classList.remove('is-iris-revealing');
      }, 720);
    });
  }

  function updateMagneticDial() {
    const activeBtn = dom.deckButtons.find((btn) => btn.dataset.view === state.viewMode);
    if (!activeBtn || !dom.deckTrack) return;
    const x = activeBtn.offsetLeft;
    const w = activeBtn.offsetWidth;
    dom.commandDeck.style.setProperty('--dial-x', `${x}px`);
    dom.commandDeck.style.setProperty('--dial-w', `${w}px`);
  }

  function openLedgerVaultWithFlip() {
    if (!dom.ledgerVault || !dom.ledgerVaultCard) return;
    const wasHidden = dom.ledgerVault.hidden;
    const firstRect = dom.ledgerStrip ? dom.ledgerStrip.getBoundingClientRect() : null;

    dom.ledgerVault.hidden = false;

    if (!wasHidden || prefersReducedMotion() || !firstRect || firstRect.width === 0) {
      return;
    }

    const lastRect = dom.ledgerVaultCard.getBoundingClientRect();
    if (lastRect.width === 0 || lastRect.height === 0) return;

    const dx = firstRect.left - lastRect.left;
    const dy = firstRect.top - lastRect.top;
    const sx = Math.max(0.15, firstRect.width / lastRect.width);
    const sy = Math.max(0.08, firstRect.height / lastRect.height);

    dom.ledgerVaultCard.style.transition = 'none';
    dom.ledgerVaultCard.style.transform = `translate3d(${dx}px, ${dy}px, 0) scale(${sx}, ${sy})`;
    dom.ledgerVaultCard.style.opacity = '0.55';

    void dom.ledgerVaultCard.offsetWidth;

    dom.ledgerVaultCard.style.transition =
      'transform 420ms cubic-bezier(0.22, 1, 0.36, 1), opacity 260ms ease';
    dom.ledgerVaultCard.style.transform = 'translate3d(0, 0, 0) scale(1, 1)';
    dom.ledgerVaultCard.style.opacity = '1';

    window.setTimeout(() => {
      if (dom.ledgerVaultCard) {
        dom.ledgerVaultCard.style.transition = '';
        dom.ledgerVaultCard.style.transform = '';
        dom.ledgerVaultCard.style.opacity = '';
      }
    }, 440);
  }

  function closeLedgerVaultWithFlip(onDone) {
    if (!dom.ledgerVault || dom.ledgerVault.hidden) {
      if (onDone) onDone();
      return;
    }

    const stripRect = dom.ledgerStrip ? dom.ledgerStrip.getBoundingClientRect() : null;
    const cardRect = dom.ledgerVaultCard ? dom.ledgerVaultCard.getBoundingClientRect() : null;

    if (
      prefersReducedMotion() ||
      !stripRect ||
      !cardRect ||
      stripRect.width === 0 ||
      cardRect.width === 0
    ) {
      dom.ledgerVault.hidden = true;
      if (onDone) onDone();
      return;
    }

    const dx = stripRect.left - cardRect.left;
    const dy = stripRect.top - cardRect.top;
    const sx = Math.max(0.15, stripRect.width / cardRect.width);
    const sy = Math.max(0.08, stripRect.height / cardRect.height);

    dom.ledgerVaultCard.style.transition =
      'transform 300ms cubic-bezier(0.22, 1, 0.36, 1), opacity 240ms ease';
    dom.ledgerVaultCard.style.transform = `translate3d(${dx}px, ${dy}px, 0) scale(${sx}, ${sy})`;
    dom.ledgerVaultCard.style.opacity = '0.2';

    window.setTimeout(() => {
      dom.ledgerVault.hidden = true;
      dom.ledgerVaultCard.style.transition = '';
      dom.ledgerVaultCard.style.transform = '';
      dom.ledgerVaultCard.style.opacity = '';
      if (onDone) onDone();
    }, 305);
  }

  function setViewMode(nextMode, options = {}) {
    const normalized = VIEW_MODES.includes(nextMode) ? nextMode : 'split';
    const prevMode = state.viewMode;
    if (prevMode === normalized && !options.force) {
      updateMagneticDial();
      return;
    }

    const prevIdx = VIEW_MODES.indexOf(prevMode);
    const nextIdx = VIEW_MODES.indexOf(normalized);

    if (prevMode !== 'ledger') {
      state.lastWorkspaceView = prevMode;
    }
    state.viewMode = normalized;

    // Actualizar botones Command Deck + Dial Magnético
    dom.deckButtons.forEach((btn) => {
      const isMatch = btn.dataset.view === normalized;
      btn.classList.toggle('is-active', isMatch);
      btn.setAttribute('aria-pressed', String(isMatch));
    });
    updateMagneticDial();

    if (normalized === 'ledger') {
      openLedgerVaultWithFlip();
    } else if (prevMode === 'ledger') {
      dom.cameraStage.dataset.viewMode = normalized;
      closeLedgerVaultWithFlip();
    } else {
      dom.cameraStage.dataset.viewMode = normalized;
      if (!options.silentMotion && prevIdx !== -1 && nextIdx !== -1 && prevIdx !== nextIdx) {
        triggerWhipPan(nextIdx > prevIdx ? 'right' : 'left');
      }
    }

    syncUrlQueryParams();
  }

  function syncUrlQueryParams() {
    const url = new URL(window.location.href);
    const activeDeal = getActiveDeal();
    if (activeDeal && activeDeal.id) {
      url.searchParams.set('deal', activeDeal.id);
    } else if (!state.handoffDealParam) {
      url.searchParams.delete('deal');
    }

    if (state.viewMode !== 'split') {
      url.searchParams.set('view', state.viewMode);
    } else {
      url.searchParams.delete('view');
    }
    window.history.replaceState({}, '', url.toString());
  }

  /* ------------------------------------------------------------------------
     6. Verificador Criptográfico SHA-256 en Cliente (idéntico a core/ledger.ts)
     ------------------------------------------------------------------------ */
  async function sha256HexBrowser(message) {
    const bytes = new TextEncoder().encode(message);
    if (window.crypto && window.crypto.subtle) {
      const digest = await crypto.subtle.digest('SHA-256', bytes);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
    // Fallback determinístico solo para contextos LAN HTTP sin WebCrypto en modo offline
    let h1 = 0xdeadbeef;
    let h2 = 0x41c6ce57;
    for (let i = 0; i < bytes.length; i += 1) {
      const ch = bytes[i];
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    const hexPart =
      (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
    return hexPart.repeat(4);
  }

  async function computeLedgerEntryHashBrowser(entry) {
    const canonical = [
      entry.index,
      entry.timestamp,
      entry.dealId,
      entry.event,
      entry.amountCents,
      entry.prevHash,
    ].join('|');
    return sha256HexBrowser(canonical);
  }

  function computeBalancesLocal(entries) {
    let emisorExterno = 0;
    let custodiaEscrow = 0;
    let proveedorLiberado = 0;

    for (const entry of entries) {
      const amount = Number(entry.amountCents) || 0;
      if (entry.debitAccount === 'EMISOR_EXTERNO') emisorExterno -= amount;
      else if (entry.debitAccount === 'CUSTODIA_ESCROW') custodiaEscrow -= amount;

      if (entry.creditAccount === 'CUSTODIA_ESCROW') custodiaEscrow += amount;
      else if (entry.creditAccount === 'PROVEEDOR_LIBERADO') proveedorLiberado += amount;
    }

    const totalSumCents = emisorExterno + custodiaEscrow + proveedorLiberado;
    return {
      EMISOR_EXTERNO: emisorExterno,
      CUSTODIA_ESCROW: custodiaEscrow,
      PROVEEDOR_LIBERADO: proveedorLiberado,
      totalSumCents,
      balanced: totalSumCents === 0,
    };
  }

  async function verifyLedgerLocal(entries, serverReport = null) {
    const corrupted = new Set();
    const issues = [];

    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (entry.index !== i) {
        corrupted.add(i);
        issues.push({ index: i, code: 'INVALID_INDEX', message: `Índice inválido en bloque #${i}` });
      }
      if (i === 0) {
        if (entry.prevHash !== GENESIS_PREV_HASH) {
          corrupted.add(i);
          issues.push({
            index: i,
            code: 'INVALID_GENESIS_PREV_HASH',
            message: 'prevHash del bloque génesis alterado',
          });
        }
      } else if (entry.prevHash !== entries[i - 1].hash) {
        corrupted.add(i);
        issues.push({
          index: i,
          code: 'BROKEN_PREV_HASH',
          message: `Ruptura de cadena prevHash en bloque #${i}`,
        });
      }

      if (window.crypto && window.crypto.subtle) {
        const expectedHash = await computeLedgerEntryHashBrowser(entry);
        if (entry.hash !== expectedHash) {
          corrupted.add(i);
          issues.push({
            index: i,
            code: 'HASH_MISMATCH',
            message: `Bloque #${i}: hash almacenado no coincide con SHA-256 recalculado`,
            expected: expectedHash,
            actual: entry.hash,
          });
        }
      }
    }

    if (serverReport && Array.isArray(serverReport.issues)) {
      for (const issue of serverReport.issues) {
        if (typeof issue.index === 'number') {
          corrupted.add(issue.index);
        }
      }
    }
    if (serverReport && serverReport.valid === false && typeof serverReport.brokenAtIndex === 'number') {
      corrupted.add(serverReport.brokenAtIndex);
    }

    const balances =
      serverReport && serverReport.balances ? serverReport.balances : computeBalancesLocal(entries);
    const valid =
      serverReport && typeof serverReport.valid === 'boolean'
        ? serverReport.valid && corrupted.size === 0
        : corrupted.size === 0 && balances.balanced;

    state.corruptedIndices = corrupted;
    state.integrityReport = {
      valid,
      totalEntries: entries.length,
      headHash: entries.length > 0 ? entries[entries.length - 1].hash : null,
      brokenAtIndex:
        serverReport && serverReport.brokenAtIndex !== undefined && serverReport.brokenAtIndex !== null
          ? serverReport.brokenAtIndex
          : issues.length > 0
            ? issues[0].index
            : null,
      balances,
      issues: serverReport && Array.isArray(serverReport.issues) && serverReport.issues.length > 0
        ? serverReport.issues
        : issues,
    };
  }

  /* ------------------------------------------------------------------------
     7. Generación de Códigos QR (qrcode CDN + Fallback Visual Limpio)
     ------------------------------------------------------------------------ */
  function renderQrToCanvas(canvas, text, size = 180) {
    if (!canvas || !text) return;
    if (window.QRCode && typeof window.QRCode.toCanvas === 'function') {
      window.QRCode.toCanvas(
        canvas,
        String(text),
        {
          width: size,
          margin: 1,
          color: {
            dark: '#080612',
            light: '#FFFFFF',
          },
          errorCorrectionLevel: 'M',
        },
        (err) => {
          if (err) {
            drawFallbackQrMatrix(canvas, String(text), size);
          }
        },
      );
    } else {
      drawFallbackQrMatrix(canvas, String(text), size);
    }
  }

  function drawFallbackQrMatrix(canvas, text, size) {
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.fillStyle = '#FFFFFF';
    ctx.fillRect(0, 0, size, size);
    ctx.fillStyle = '#080612';
    const cells = 21;
    const cell = Math.floor(size / (cells + 2));
    const offset = Math.floor((size - cell * cells) / 2);

    const drawFinder = (gx, gy) => {
      ctx.fillRect(offset + gx * cell, offset + gy * cell, 7 * cell, 7 * cell);
      ctx.fillStyle = '#FFFFFF';
      ctx.fillRect(offset + (gx + 1) * cell, offset + (gy + 1) * cell, 5 * cell, 5 * cell);
      ctx.fillStyle = '#080612';
      ctx.fillRect(offset + (gx + 2) * cell, offset + (gy + 2) * cell, 3 * cell, 3 * cell);
    };

    drawFinder(0, 0);
    drawFinder(cells - 7, 0);
    drawFinder(0, cells - 7);

    let seed = 2166136261;
    for (let i = 0; i < text.length; i += 1) {
      seed ^= text.charCodeAt(i);
      seed = Math.imul(seed, 16777619);
    }

    for (let y = 0; y < cells; y += 1) {
      for (let x = 0; x < cells; x += 1) {
        const inFinder =
          (x < 8 && y < 8) || (x >= cells - 8 && y < 8) || (x < 8 && y >= cells - 8);
        if (inFinder) continue;
        seed ^= seed << 13;
        seed ^= seed >>> 17;
        seed ^= seed << 5;
        if ((seed & 1) === 1) {
          ctx.fillRect(offset + x * cell, offset + y * cell, cell, cell);
        }
      }
    }
  }

  function buildHandoffUrl(dealId) {
    const base = `${window.location.origin}${window.location.pathname}`;
    return `${base}?deal=${encodeURIComponent(dealId)}&view=provider`;
  }

  /* ------------------------------------------------------------------------
     8. Compresión de Imagen en <canvas> (<=1024px, JPEG 0.75) & Webcam
     ------------------------------------------------------------------------ */
  function estimateBase64Bytes(dataUrl) {
    const comma = dataUrl.indexOf(',');
    const b64 = comma >= 0 ? dataUrl.slice(comma + 1) : dataUrl;
    return Math.round((b64.length * 3) / 4);
  }

  function compressDrawableToJpeg(source, srcWidth, srcHeight) {
    const maxDim = 1024;
    let targetW = srcWidth;
    let targetH = srcHeight;

    if (targetW > maxDim || targetH > maxDim) {
      if (targetW >= targetH) {
        targetH = Math.max(1, Math.round((targetH * maxDim) / targetW));
        targetW = maxDim;
      } else {
        targetW = Math.max(1, Math.round((targetW * maxDim) / targetH));
        targetH = maxDim;
      }
    }

    const canvas = document.createElement('canvas');
    canvas.width = targetW;
    canvas.height = targetH;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#080612';
    ctx.fillRect(0, 0, targetW, targetH);
    ctx.drawImage(source, 0, 0, targetW, targetH);

    const dataUrl = canvas.toDataURL('image/jpeg', 0.75);
    return {
      dataUrl,
      width: targetW,
      height: targetH,
      byteLength: estimateBase64Bytes(dataUrl),
    };
  }

  function compressImageFile(file) {
    return new Promise((resolve, reject) => {
      if (!file || !file.type.startsWith('image/')) {
        reject(new Error('Selecciona un archivo de imagen válido.'));
        return;
      }
      const objectUrl = URL.createObjectURL(file);
      const img = new Image();
      img.onload = () => {
        try {
          const compressed = compressDrawableToJpeg(
            img,
            img.naturalWidth || img.width,
            img.naturalHeight || img.height,
          );
          URL.revokeObjectURL(objectUrl);
          resolve(compressed);
        } catch (err) {
          URL.revokeObjectURL(objectUrl);
          reject(err);
        }
      };
      img.onerror = () => {
        URL.revokeObjectURL(objectUrl);
        reject(new Error('No fue posible decodificar la fotografía seleccionada.'));
      };
      img.src = objectUrl;
    });
  }

  async function handleSelectedImageFile(file) {
    if (!file) return;
    try {
      const compressed = await compressImageFile(file);
      stopWebcam();
      state.compressedEvidence = compressed;
      renderWorkspace();
      const kb = Math.max(1, Math.round(compressed.byteLength / 1024));
      showToast(`Imagen comprimida en cliente (${compressed.width}×${compressed.height} · ${kb} KB)`, 'default');
    } catch (err) {
      showToast(err.message || 'Error al procesar imagen', 'alert');
    }
  }

  async function toggleWebcam() {
    if (state.webcamStream) {
      stopWebcam();
      return;
    }
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
      showToast('Este navegador no expone getUserMedia; utiliza el selector de archivo.', 'alert');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: 'environment' },
          width: { ideal: 1280 },
          height: { ideal: 720 },
        },
        audio: false,
      });
      state.webcamStream = stream;
      dom.webcamVideo.srcObject = stream;
      dom.webcamStage.hidden = false;
      dom.btnToggleWebcamText.textContent = 'Cerrar Webcam';
    } catch {
      showToast('Permiso de cámara denegado o cámara no disponible.', 'alert');
    }
  }

  function snapWebcamFrame() {
    if (!state.webcamStream || !dom.webcamVideo.videoWidth) {
      showToast('Esperando señal de video…', 'default');
      return;
    }
    const compressed = compressDrawableToJpeg(
      dom.webcamVideo,
      dom.webcamVideo.videoWidth,
      dom.webcamVideo.videoHeight,
    );
    state.compressedEvidence = compressed;
    stopWebcam();
    renderWorkspace();
    const kb = Math.max(1, Math.round(compressed.byteLength / 1024));
    showToast(`Fotograma capturado (${compressed.width}×${compressed.height} · ${kb} KB)`, 'verified');
  }

  function stopWebcam() {
    if (state.webcamStream) {
      state.webcamStream.getTracks().forEach((track) => track.stop());
      state.webcamStream = null;
    }
    if (dom.webcamVideo) {
      dom.webcamVideo.srcObject = null;
    }
    if (dom.webcamStage) {
      dom.webcamStage.hidden = true;
    }
    if (dom.btnToggleWebcamText) {
      dom.btnToggleWebcamText.textContent = 'Webcam en Vivo';
    }
  }

  /* ------------------------------------------------------------------------
     9. Cliente HTTP Multi-Ruta & Motor SSE (/api/stream) con Reconexión
     ------------------------------------------------------------------------ */
  async function apiFetchCandidates(candidates, options = {}) {
    let lastError = null;

    for (const candidate of candidates) {
      const url = typeof candidate === 'string' ? candidate : candidate.url;
      const method = (candidate.method || options.method || 'GET').toUpperCase();
      const bodyObj = candidate.body !== undefined ? candidate.body : options.body;

      try {
        const init = {
          method,
          headers: {
            Accept: 'application/json',
            ...(bodyObj !== undefined ? { 'Content-Type': 'application/json' } : {}),
          },
          ...(bodyObj !== undefined ? { body: JSON.stringify(bodyObj) } : {}),
        };

        const res = await fetch(url, init);
        if (res.status === 404 || res.status === 405) {
          continue;
        }

        const contentType = res.headers.get('content-type') || '';
        const payload = contentType.includes('application/json')
          ? await res.json()
          : { message: await res.text() };

        if (!res.ok) {
          const message =
            (payload && (payload.error?.message || payload.error || payload.message)) ||
            `Error HTTP ${res.status}`;
          const err = new Error(typeof message === 'string' ? message : JSON.stringify(message));
          err.status = res.status;
          err.payload = payload;
          throw err;
        }

        state.offlineDemoMode = false;
        return payload;
      } catch (err) {
        if (err && err.status && err.status !== 404 && err.status !== 405) {
          throw err;
        }
        lastError = err;
      }
    }

    throw lastError || new Error('Endpoint API no disponible');
  }

  function getActiveDeal() {
    if (!state.activeDealId || state.activeDealId === '__new__') {
      return null;
    }
    return state.deals.find((d) => d.id === state.activeDealId) || null;
  }

  function upsertDeal(incomingDeal, selectIt = false) {
    if (!incomingDeal || !incomingDeal.id) return;
    const prevDeal = state.deals.find((d) => d.id === incomingDeal.id);
    const prevState = prevDeal ? prevDeal.state : null;

    const idx = state.deals.findIndex((d) => d.id === incomingDeal.id);
    if (idx >= 0) {
      state.deals[idx] = { ...state.deals[idx], ...incomingDeal };
    } else {
      state.deals.unshift(incomingDeal);
    }

    if (selectIt || state.activeDealId === incomingDeal.id || state.handoffDealParam === incomingDeal.id) {
      state.activeDealId = incomingDeal.id;
    }

    // Disparar Iris Mask Reveal cuando el trato activo pasa a FUNDS_LOCKED (Webhook CoDi recibido)
    const isCurrent = state.activeDealId === incomingDeal.id;
    if (
      isCurrent &&
      incomingDeal.state === 'FUNDS_LOCKED' &&
      prevState &&
      prevState !== 'FUNDS_LOCKED'
    ) {
      triggerIrisReveal();
      showToast('Webhook CoDi verificado · Fondos bloqueados en CUSTODIA_ESCROW', 'verified');
    } else if (
      isCurrent &&
      incomingDeal.state === 'READY_FOR_HANDSHAKE' &&
      prevState &&
      prevState !== 'READY_FOR_HANDSHAKE'
    ) {
      state.isAuditingEvidence = false;
      showToast(
        'Gemini Vision aprobó evidencia · Completa el doble candado con NIP o QR',
        'verified',
      );
    } else if (
      isCurrent &&
      incomingDeal.state === 'FULFILLED' &&
      prevState &&
      prevState !== 'FULFILLED'
    ) {
      state.isAuditingEvidence = false;
      stopHmacRotation();
      state.rotatingPass = null;
      state.lastFetchedHmacKey = '';
      lastReleaseQrPayload = '';
      showToast('Entrega confirmada y sellada en ambos paneles', 'verified');
    } else if (
      isCurrent &&
      incomingDeal.state === 'VERIFIED_RELEASED' &&
      prevState &&
      prevState !== 'VERIFIED_RELEASED'
    ) {
      state.isAuditingEvidence = false;
      showToast('Evidencia aprobada por Gemini Vision · Fondos liberados', 'verified');
    } else if (
      isCurrent &&
      incomingDeal.state === 'REJECTED' &&
      prevState &&
      prevState !== 'REJECTED'
    ) {
      state.isAuditingEvidence = false;
      showToast('Gemini Vision rechazó la evidencia enviada', 'alert');
    } else if (
      isCurrent &&
      incomingDeal.state === 'EXPIRED' &&
      prevState &&
      prevState !== 'EXPIRED'
    ) {
      state.isAuditingEvidence = false;
      showToast('Ventana TTL de 300s expirada', 'alert');
    }

    if (isCurrent && incomingDeal.passBurned === true) {
      stopHmacRotation();
      state.rotatingPass = null;
      state.lastFetchedHmacKey = '';
      lastReleaseQrPayload = '';
    }
  }

  async function ingestServerPayload(payload) {
    if (!payload || typeof payload !== 'object') return;

    const inner = payload.data && typeof payload.data === 'object' ? payload.data : payload;
    let shouldRender = false;

    if (Array.isArray(inner.deals)) {
      const existingMap = new Map(state.deals.map((d) => [d.id, d]));
      const merged = inner.deals.map((d) => ({ ...(existingMap.get(d.id) || {}), ...d }));
      // Ordenar más recientes primero preservando acceso a históricos
      merged.sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
      state.deals = merged;

      if (state.handoffDealParam && merged.some((d) => d.id === state.handoffDealParam)) {
        state.activeDealId = state.handoffDealParam;
      } else if (
        state.activeDealId !== '__new__' &&
        !merged.some((d) => d.id === state.activeDealId)
      ) {
        state.activeDealId = merged[0] ? merged[0].id : '__new__';
      }
      shouldRender = true;
    }

    const fallbackExpiresAt =
      (inner.codiCharge && inner.codiCharge.expiresAt) || inner.expiresAt || undefined;

    if (inner.deal && inner.deal.id) {
      upsertDeal(
        fallbackExpiresAt && !inner.deal.expiresAt
          ? { ...inner.deal, expiresAt: fallbackExpiresAt }
          : inner.deal,
      );
      shouldRender = true;
    } else if (inner.id && inner.state && typeof inner.amountCents === 'number') {
      upsertDeal(
        fallbackExpiresAt && !inner.expiresAt
          ? { ...inner, expiresAt: fallbackExpiresAt }
          : inner,
      );
      shouldRender = true;
    }

    if (inner.db && typeof inner.db === 'object') {
      if (Array.isArray(inner.db.deals)) {
        state.deals = inner.db.deals
          .slice()
          .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
      }
      if (Array.isArray(inner.db.ledger)) {
        state.ledger = inner.db.ledger.slice().sort((a, b) => a.index - b.index);
      }
      shouldRender = true;
    }

    const ledgerArr = Array.isArray(inner.ledger)
      ? inner.ledger
      : Array.isArray(inner.entries)
        ? inner.entries
        : null;

    if (ledgerArr) {
      state.ledger = ledgerArr.slice().sort((a, b) => a.index - b.index);
      shouldRender = true;
    } else if (inner.ledgerEntry && typeof inner.ledgerEntry.index === 'number') {
      const e = inner.ledgerEntry;
      const existingIdx = state.ledger.findIndex((item) => item.index === e.index);
      if (existingIdx >= 0) state.ledger[existingIdx] = e;
      else state.ledger.push(e);
      state.ledger.sort((a, b) => a.index - b.index);
      shouldRender = true;
    } else if (inner.entry && typeof inner.entry.index === 'number' && inner.entry.hash) {
      const e = inner.entry;
      const existingIdx = state.ledger.findIndex((item) => item.index === e.index);
      if (existingIdx >= 0) state.ledger[existingIdx] = e;
      else state.ledger.push(e);
      state.ledger.sort((a, b) => a.index - b.index);
      shouldRender = true;
    }

    if (inner.passBurned === true && inner.dealId) {
      const idx = state.deals.findIndex((d) => d.id === inner.dealId);
      if (idx >= 0) {
        state.deals[idx] = {
          ...state.deals[idx],
          passBurned: true,
          burnedAt: inner.burnedAt || state.deals[idx].burnedAt || new Date().toISOString(),
        };
      }
      if (state.activeDealId === inner.dealId) {
        stopHmacRotation();
        state.rotatingPass = null;
        state.lastFetchedHmacKey = '';
        lastReleaseQrPayload = '';
      }
      shouldRender = true;
    }

    if (inner.releasePass && inner.releasePass.token && inner.releasePass.dealId) {
      const targetDeal = state.deals.find((d) => d.id === inner.releasePass.dealId);
      if (!targetDeal || targetDeal.passBurned !== true) {
        const rp = inner.releasePass;
        state.rotatingPass = {
          dealId: rp.dealId,
          token: rp.token,
          numericCode: rp.numericCode || deriveNumericCodeFromHex(rp.token),
          windowIndex: rp.windowIndex,
          qrPayload: rp.qrPayload,
        };
        state.lastFetchedHmacKey = `${rp.dealId}:${rp.windowIndex}`;
        shouldRender = true;
      }
    }

    const serverIntegrity =
      inner.integrity || inner.integrityReport || inner.verification || inner.report || null;

    if (shouldRender || serverIntegrity) {
      await verifyLedgerLocal(state.ledger, serverIntegrity);
      renderAll();
    }
  }

  async function syncFullStateFromServer() {
    try {
      const snapshot = await apiFetchCandidates(['/api/state', '/api/bootstrap']);
      await ingestServerPayload(snapshot);
      return true;
    } catch {
      try {
        const [dealsRes, ledgerRes] = await Promise.all([
          apiFetchCandidates(['/api/deals']),
          apiFetchCandidates(['/api/ledger']),
        ]);
        const dealsList = Array.isArray(dealsRes) ? dealsRes : dealsRes.deals || [];
        const ledgerList = Array.isArray(ledgerRes) ? ledgerRes : ledgerRes.ledger || ledgerRes.entries || [];
        const integrity = ledgerRes.integrity || ledgerRes.integrityReport || ledgerRes.report || null;
        await ingestServerPayload({ deals: dealsList, ledger: ledgerList, integrity });
        return true;
      } catch {
        return false;
      }
    }
  }

  // Motor EventSource('/api/stream') con reconexión exponencial automática
  let eventSource = null;
  let sseReconnectTimer = null;
  let sseRetryAttempt = 0;

  function setSseStatus(status, customLabel) {
    state.sseStatus = status;
    if (!dom.sseBadge || !dom.sseBadgeText) return;
    dom.sseBadge.dataset.status = status;
    if (customLabel) {
      dom.sseBadgeText.textContent = customLabel;
      return;
    }
    if (status === 'live') dom.sseBadgeText.textContent = 'SSE LIVE';
    else if (status === 'reconnecting') dom.sseBadgeText.textContent = 'SSE RETRY';
    else if (status === 'error') dom.sseBadgeText.textContent = 'LOCAL DEMO';
    else dom.sseBadgeText.textContent = 'SSE SYNC';
  }

  function connectSseStream() {
    if (sseReconnectTimer) {
      clearTimeout(sseReconnectTimer);
      sseReconnectTimer = null;
    }
    if (eventSource) {
      try {
        eventSource.close();
      } catch {
        // ignore
      }
      eventSource = null;
    }

    try {
      const es = new EventSource('/api/stream');
      eventSource = es;

      es.onopen = () => {
        const wasReconnecting = sseRetryAttempt > 0;
        sseRetryAttempt = 0;
        state.offlineDemoMode = false;
        setSseStatus('live', 'SSE LIVE');
        if (wasReconnecting) {
          syncFullStateFromServer();
        }
      };

      let lastSseFrameData = '';
      let lastSseFrameTime = 0;

      const handleRawEvent = (evt) => {
        if (!evt || !evt.data) return;
        const now = performance.now();
        if (evt.data === lastSseFrameData && now - lastSseFrameTime < 80) {
          return;
        }
        lastSseFrameData = evt.data;
        lastSseFrameTime = now;
        try {
          const parsed = JSON.parse(evt.data);
          if (parsed && parsed.type === 'heartbeat') return;
          ingestServerPayload(parsed);
        } catch {
          // Heartbeat o comentario plano
        }
      };

      es.onmessage = handleRawEvent;

      const namedEvents = [
        'init',
        'state',
        'sync',
        'snapshot',
        'connected',
        'deal',
        'deal_created',
        'deal_updated',
        'deal_expired',
        'deal:created',
        'deal:updated',
        'deal:funded',
        'deal:auditing',
        'deal:ready_for_handshake',
        'deal:fulfilled',
        'deal:released',
        'deal:rejected',
        'deal:expired',
        'hmac:burned',
        'ledger:tampered',
        'ledger:restored',
        'codi_paid',
        'webhook_processed',
        'funds_locked',
        'evidence_submitted',
        'audit_completed',
        'verified_released',
        'deal_verified',
        'deal_rejected',
        'ledger',
        'ledger_entry',
        'ledger_updated',
        'ledger:updated',
        'tamper_test',
        'ledger_tampered',
        'ledger_restored',
        'seed_reset',
      ];
      namedEvents.forEach((evtName) => es.addEventListener(evtName, handleRawEvent));

      es.onerror = () => {
        try {
          es.close();
        } catch {
          // ignore
        }
        eventSource = null;
        sseRetryAttempt += 1;
        setSseStatus(state.offlineDemoMode ? 'error' : 'reconnecting');
        const delayMs = Math.min(10000, 1400 * Math.pow(1.6, Math.min(5, sseRetryAttempt - 1)));
        sseReconnectTimer = window.setTimeout(connectSseStream, delayMs);
      };
    } catch {
      setSseStatus('error');
    }
  }

  /* ------------------------------------------------------------------------
     10. Seed Local de Respaldo (Solo si el servidor aún no está levantado)
     ------------------------------------------------------------------------ */
  async function hydrateOfflineFallbackIfNeeded() {
    if (state.deals.length > 0 || state.ledger.length > 0) return;
    state.offlineDemoMode = true;
    setSseStatus('error', 'LOCAL DEMO');

    const rawEntries = [
      {
        timestamp: '2026-03-01T00:00:00.000Z',
        dealId: 'GENESIS',
        event: 'GENESIS',
        debitAccount: 'EMISOR_EXTERNO',
        creditAccount: 'CUSTODIA_ESCROW',
        amountCents: 0,
        requestId: 'seed-genesis-0',
      },
      {
        timestamp: '2026-03-10T16:00:00.000Z',
        dealId: 'deal-seed-001',
        event: 'FUNDS_LOCKED',
        debitAccount: 'EMISOR_EXTERNO',
        creditAccount: 'CUSTODIA_ESCROW',
        amountCents: 185000,
        requestId: 'seed-wh-001-lock',
      },
      {
        timestamp: '2026-03-10T16:01:45.000Z',
        dealId: 'deal-seed-001',
        event: 'VERIFIED_RELEASED',
        debitAccount: 'CUSTODIA_ESCROW',
        creditAccount: 'PROVEEDOR_LIBERADO',
        amountCents: 185000,
        requestId: 'seed-rel-001-release',
      },
      {
        timestamp: '2026-03-12T18:15:00.000Z',
        dealId: 'deal-seed-002',
        event: 'FUNDS_LOCKED',
        debitAccount: 'EMISOR_EXTERNO',
        creditAccount: 'CUSTODIA_ESCROW',
        amountCents: 420000,
        requestId: 'seed-wh-002-lock',
      },
      {
        timestamp: '2026-03-12T18:16:30.000Z',
        dealId: 'deal-seed-002',
        event: 'VERIFIED_RELEASED',
        debitAccount: 'CUSTODIA_ESCROW',
        creditAccount: 'PROVEEDOR_LIBERADO',
        amountCents: 420000,
        requestId: 'seed-rel-002-release',
      },
    ];

    const chained = [];
    for (let i = 0; i < rawEntries.length; i += 1) {
      const prevHash = i === 0 ? GENESIS_PREV_HASH : chained[i - 1].hash;
      const base = { index: i, ...rawEntries[i], prevHash };
      const hash = await computeLedgerEntryHashBrowser(base);
      chained.push({ ...base, hash });
    }

    const demoDeals = [
      {
        id: 'deal-seed-002',
        title: 'Suministro de lote de sensores industriales calibrados',
        rawPrompt: 'Liberar $4,200.00 MXN al entregar caja con 12 sensores industriales sellados.',
        amountCents: 420000,
        criteria: [
          'Caja con 12 sensores industriales visibles y etiquetados',
          'Sello de calibración intacto en empaque',
        ],
        challengeCode: 'MK-74',
        state: 'VERIFIED_RELEASED',
        aiAudit: {
          approved: true,
          confidence: 0.97,
          challengeDetected: true,
          reasoning: 'Se verifican los 12 módulos sellados y nota manuscrita física con código MK-74.',
          certificateText:
            'PACTUM certifica el cumplimiento físico verificable del trato deal-seed-002 y autoriza liquidación irreversible.',
        },
        createdAt: '2026-03-12T18:14:20.000Z',
        updatedAt: '2026-03-12T18:16:30.000Z',
      },
      {
        id: 'deal-seed-001',
        title: 'Entrega de estación de trabajo portátil reacondicionada',
        rawPrompt: 'Pagar $1,850.00 MXN al mostrar equipo encendido en pantalla de diagnóstico.',
        amountCents: 185000,
        criteria: ['Equipo encendido en escritorio sin fracturas', 'Pantalla mostrando diagnóstico OK'],
        challengeCode: 'PT-42',
        state: 'VERIFIED_RELEASED',
        aiAudit: {
          approved: true,
          confidence: 0.95,
          challengeDetected: true,
          reasoning: 'Equipo encendido sin daños estructurales y código PT-42 manuscrito junto al teclado.',
          certificateText:
            'PACTUM certifica la validación multimodal del acuerdo deal-seed-001 conforme a criterios pactados.',
        },
        createdAt: '2026-03-10T15:59:10.000Z',
        updatedAt: '2026-03-10T16:01:45.000Z',
      },
    ];

    state.deals = demoDeals;
    state.ledger = chained;
    await verifyLedgerLocal(state.ledger);
    renderAll();
  }

  /* ------------------------------------------------------------------------
     11. Acciones de Dominio (Crear Pacto, CoDi, Evidencia, HMAC 30s, Tamper)
     ------------------------------------------------------------------------ */
  async function handleCreateDealSubmit(evt) {
    evt.preventDefault();
    if (state.isCreatingDeal) return;

    const prompt = (dom.contractPrompt.value || '').trim();
    const phone = (dom.codiPhone.value || '').replace(/\D/g, '').trim();

    if (prompt.length < 10) {
      showToast('Describe las condiciones y el monto del pacto (mínimo 10 caracteres).', 'alert');
      dom.contractPrompt.focus();
      return;
    }

    if (phone && phone.length !== 10) {
      showToast('El celular CoDi Push debe contener exactamente 10 dígitos o dejarse vacío.', 'alert');
      dom.codiPhone.focus();
      return;
    }

    state.isCreatingDeal = true;
    renderEmitterPanel();

    try {
      const body = {
        prompt,
        rawPrompt: prompt,
        method: phone ? 'PUSH' : 'QR',
        ...(phone ? { phoneNumber: phone, phone } : {}),
      };

      const res = await apiFetchCandidates(
        [
          { url: '/api/deals', method: 'POST', body },
          { url: '/api/deal', method: 'POST', body },
        ],
        { method: 'POST', body },
      );

      const created = res.deal || (res.id ? res : null);
      if (created) {
        state.compressedEvidence = null;
        upsertDeal(created, true);
      }
      await ingestServerPayload(res);
      renderAll();
      syncUrlQueryParams();
      showToast(
        created && created.state === 'AWAITING_CODI'
          ? 'Pacto estructurado por Gemini y cobro CoDi emitido'
          : 'Borrador de contrato estructurado por Gemini',
        'verified',
      );
    } catch (err) {
      if (state.offlineDemoMode) {
        await createOfflineDemoDeal(prompt);
      } else {
        showToast(err.message || 'No se pudo estructurar el pacto', 'alert');
      }
    } finally {
      state.isCreatingDeal = false;
      renderAll();
    }
  }

  function parsePesosStringToCentsInt(rawToken) {
    if (!rawToken) return 100;
    const normalized = String(rawToken).replace(/,/g, '').trim();
    const parts = normalized.split('.');
    const wholePesos = Number.parseInt(parts[0] || '0', 10) || 0;
    const cents = Number.parseInt((parts[1] || '').padEnd(2, '0').slice(0, 2), 10) || 0;
    const totalCents = wholePesos * 100 + cents;
    return Number.isSafeInteger(totalCents) && totalCents > 0 ? totalCents : 100;
  }

  async function createOfflineDemoDeal(prompt) {
    const match = prompt.match(/\$?\s*(\d+(?:\.\d{1,2})?)/);
    const amountCents = match ? Math.max(100, parsePesosStringToCentsInt(match[1])) : 100;
    const id = `deal-local-${Date.now().toString(36)}`;
    const letters = 'ABCDEFGHJKMNPQRSTUVWXYZ';
    const code = `${letters[Math.floor(Math.random() * letters.length)]}${letters[Math.floor(Math.random() * letters.length)]}-${String(Math.floor(10 + Math.random() * 89))}`;
    const deal = {
      id,
      title: prompt.slice(0, 72),
      rawPrompt: prompt,
      amountCents,
      criteria: [
        'Objeto o entregable principal claramente visible y completo',
        `Nota física manuscrita con el código reto ${code} dentro de la escena`,
      ],
      challengeCode: code,
      state: 'AWAITING_CODI',
      peyChargeId: `pey_local_${id}`,
      qrPayload: JSON.stringify({ TYP: 20, CRY: 'MXN', AMT: amountCents, REF: id, DES: code }),
      expiresAt: new Date(Date.now() + ESCROW_TTL_SECONDS * 1000).toISOString(),
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    state.compressedEvidence = null;
    upsertDeal(deal, true);
    showToast('Pacto local de demostración generado', 'verified');
  }

  async function handleIssueCodiForDraft() {
    const deal = getActiveDeal();
    if (!deal || state.isIssuingCodi) return;

    const phone = (dom.codiPhone.value || '').replace(/\D/g, '').trim();
    const body = {
      dealId: deal.id,
      method: phone.length === 10 ? 'PUSH' : 'QR',
      ...(phone.length === 10 ? { phoneNumber: phone, phone } : {}),
    };

    state.isIssuingCodi = true;
    renderEmitterPanel();

    try {
      const res = await apiFetchCandidates([
        { url: `/api/deals/${encodeURIComponent(deal.id)}/codi`, method: 'POST', body },
        { url: `/api/deals/${encodeURIComponent(deal.id)}/charge`, method: 'POST', body },
        { url: `/api/deals/${encodeURIComponent(deal.id)}/fund`, method: 'POST', body },
        { url: '/api/codi/charge', method: 'POST', body },
      ]);
      await ingestServerPayload(res);
      const codiExpiresAt =
        (res && (res.expiresAt || (res.codiCharge && res.codiCharge.expiresAt) || (res.deal && res.deal.expiresAt))) ||
        '';
      if (codiExpiresAt) {
        startCodiQrCountdown(codiExpiresAt, (res.deal && res.deal.id) || deal.id);
      }
      showToast('Mensaje de cobro CoDi emitido en api.pey.mx', 'verified');
    } catch (err) {
      showToast(err.message || 'Error al emitir orden CoDi', 'alert');
    } finally {
      state.isIssuingCodi = false;
      renderAll();
    }
  }

  async function handleSimulateCodiWebhook() {
    const deal = getActiveDeal();
    if (!deal) return;

    try {
      const idEnc = encodeURIComponent(deal.id);
      const body = { dealId: deal.id };
      const res = await apiFetchCandidates([
        { url: `/api/sandbox/simulate-webhook/${idEnc}`, method: 'POST', body },
        { url: `/api/deals/${idEnc}/simulate-webhook`, method: 'POST', body },
        { url: `/api/deals/${idEnc}/simulate-codi`, method: 'POST', body },
        { url: '/api/webhooks/pey/simulate', method: 'POST', body },
      ]);
      await ingestServerPayload(res);
    } catch (err) {
      if (state.offlineDemoMode) {
        const expiresAt = new Date(Date.now() + ESCROW_TTL_SECONDS * 1000).toISOString();
        const nextIndex = state.ledger.length;
        const prevHash = nextIndex === 0 ? GENESIS_PREV_HASH : state.ledger[nextIndex - 1].hash;
        const baseEntry = {
          index: nextIndex,
          timestamp: new Date().toISOString(),
          dealId: deal.id,
          event: 'FUNDS_LOCKED',
          debitAccount: 'EMISOR_EXTERNO',
          creditAccount: 'CUSTODIA_ESCROW',
          amountCents: deal.amountCents,
          requestId: `local-wh-${Date.now()}`,
          prevHash,
        };
        const hash = await computeLedgerEntryHashBrowser(baseEntry);
        state.ledger.push({ ...baseEntry, hash });
        await verifyLedgerLocal(state.ledger);
        upsertDeal({ ...deal, state: 'FUNDS_LOCKED', expiresAt, updatedAt: new Date().toISOString() });
        renderAll();
      } else {
        showToast(err.message || 'Simulador de webhook deshabilitado en este servidor', 'alert');
      }
    }
  }

  async function handleSubmitEvidence() {
    const deal = getActiveDeal();
    if (!deal || !state.compressedEvidence || state.isAuditingEvidence) return;

    state.isAuditingEvidence = true;
    renderProviderPanel();

    const dataUrl = state.compressedEvidence.dataUrl;
    const idEnc = encodeURIComponent(deal.id);
    const body = {
      dealId: deal.id,
      imageBase64: dataUrl,
      evidenceImageBase64: dataUrl,
      mimeType: 'image/jpeg',
    };

    try {
      const res = await apiFetchCandidates([
        { url: `/api/deals/${idEnc}/evidence`, method: 'POST', body },
        { url: `/api/deals/${idEnc}/audit`, method: 'POST', body },
        { url: '/api/evidence', method: 'POST', body },
      ]);
      state.isAuditingEvidence = false;
      await ingestServerPayload(res);
    } catch (err) {
      if (state.offlineDemoMode) {
        await new Promise((r) => setTimeout(r, 1500));
        state.isAuditingEvidence = false;
        const nextIndex = state.ledger.length;
        const prevHash = nextIndex === 0 ? GENESIS_PREV_HASH : state.ledger[nextIndex - 1].hash;
        const baseEntry = {
          index: nextIndex,
          timestamp: new Date().toISOString(),
          dealId: deal.id,
          event: 'VERIFIED_RELEASED',
          debitAccount: 'CUSTODIA_ESCROW',
          creditAccount: 'PROVEEDOR_LIBERADO',
          amountCents: deal.amountCents,
          requestId: `local-rel-${Date.now()}`,
          prevHash,
        };
        const hash = await computeLedgerEntryHashBrowser(baseEntry);
        state.ledger.push({ ...baseEntry, hash });
        await verifyLedgerLocal(state.ledger);
        upsertDeal({
          ...deal,
          state: 'VERIFIED_RELEASED',
          evidenceImageBase64: dataUrl,
          aiAudit: {
            approved: true,
            confidence: 0.96,
            challengeDetected: true,
            reasoning: `Demostración local: fotografía comprimida (${state.compressedEvidence.width}×${state.compressedEvidence.height}) validada con código reto ${deal.challengeCode}.`,
            certificateText: `Certificación local PACTUM para el trato ${deal.id}.`,
          },
          updatedAt: new Date().toISOString(),
        });
        renderAll();
      } else {
        state.isAuditingEvidence = false;
        renderProviderPanel();
        showToast(err.message || 'Error al auditar evidencia con Gemini Vision', 'alert');
      }
    }
  }

  // Pase de Liberación Dual: HMAC-SHA256 rotativo cada 30s + Código Numérico + QR + Anillo SVG
  function deriveNumericCodeFromHex(hexToken) {
    const clean = (hexToken || '').replace(/[^0-9a-fA-F]/g, '').padEnd(8, '0');
    const num = Number.parseInt(clean.slice(0, 8), 16) % 1000000;
    const six = String(num).padStart(6, '0');
    return `${six.slice(0, 3)} ${six.slice(3)}`;
  }

  async function deriveWebCryptoFallbackHmac(dealId, windowIndex) {
    const msg = `pactum:handoff:v1:${dealId}:${windowIndex}`;
    if (window.crypto && window.crypto.subtle) {
      const enc = new TextEncoder();
      const key = await crypto.subtle.importKey(
        'raw',
        enc.encode('pactum-client-visual-totp-sync'),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign'],
      );
      const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
      return Array.from(new Uint8Array(sig))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
    return GENESIS_PREV_HASH;
  }

  function isPassOpenState(deal) {
    return (
      deal &&
      deal.passBurned !== true &&
      (deal.state === 'READY_FOR_HANDSHAKE' || deal.state === 'VERIFIED_RELEASED')
    );
  }

  function isDealSealedState(deal) {
    return deal && (deal.state === 'FULFILLED' || deal.passBurned === true);
  }

  function markDealPassBurned(dealId, burnedAt, nextState) {
    if (!dealId) return;
    const effectiveBurnedAt = burnedAt || new Date().toISOString();
    stopHmacRotation();
    state.rotatingPass = null;
    state.lastFetchedHmacKey = '';
    lastReleaseQrPayload = '';

    const idx = state.deals.findIndex((d) => d.id === dealId);
    if (idx >= 0) {
      const current = state.deals[idx];
      const resolvedState =
        nextState || (current.state === 'READY_FOR_HANDSHAKE' ? 'FULFILLED' : current.state);
      state.deals[idx] = {
        ...current,
        state: resolvedState,
        passBurned: true,
        burnedAt: effectiveBurnedAt,
      };
    }
  }

  async function refreshRotatingReleasePass(deal) {
    if (!isPassOpenState(deal)) {
      stopHmacRotation();
      return;
    }
    const windowIndex = Math.floor(Date.now() / (HMAC_WINDOW_SECONDS * 1000));
    const cacheKey = `${deal.id}:${windowIndex}`;
    if (state.lastFetchedHmacKey === cacheKey && state.rotatingPass) {
      return;
    }
    state.lastFetchedHmacKey = cacheKey;

    let tokenHex = '';
    let numericCode = '';
    let qrPayload = '';

    if (!state.offlineDemoMode) {
      try {
        const idEnc = encodeURIComponent(deal.id);
        const res = await apiFetchCandidates([
          `/api/deals/${idEnc}/release-token`,
          `/api/deals/${idEnc}/token`,
          `/api/deals/${idEnc}/hmac-token`,
          `/api/tokens/${idEnc}`,
        ]);
        const data = res.tokenData || res.rotatingToken || res;
        tokenHex = typeof data.token === 'string' ? data.token : '';
        numericCode = data.numericCode || data.code || '';
        qrPayload = data.qrPayload || '';
      } catch (err) {
        if (
          err &&
          (err.status === 409 ||
            (err.payload && err.payload.error === 'TOKEN_ALREADY_BURNED'))
        ) {
          markDealPassBurned(deal.id, err.payload && err.payload.burnedAt);
          renderAll();
          return;
        }
        // Si el servidor no expone endpoint separado, cae a derivación WebCrypto determinística por ventana de 30s
      }
    }

    const latestDeal = getActiveDeal();
    if (!latestDeal || latestDeal.id !== deal.id || !isPassOpenState(latestDeal)) {
      stopHmacRotation();
      return;
    }

    if (!tokenHex) {
      tokenHex = await deriveWebCryptoFallbackHmac(deal.id, windowIndex);
    }
    if (!numericCode) {
      numericCode = deriveNumericCodeFromHex(tokenHex);
    }
    if (!qrPayload) {
      qrPayload = JSON.stringify({
        protocol: 'PACTUM_RELEASE_V1',
        dealId: deal.id,
        window: windowIndex,
        code: numericCode.replace(/\s+/g, ''),
        hmac: tokenHex,
      });
    }

    const afterDeriveDeal = getActiveDeal();
    if (
      !afterDeriveDeal ||
      afterDeriveDeal.id !== deal.id ||
      !isPassOpenState(afterDeriveDeal)
    ) {
      stopHmacRotation();
      return;
    }

    state.rotatingPass = {
      dealId: deal.id,
      token: tokenHex,
      numericCode,
      windowIndex,
      qrPayload,
    };

    renderReleasePassCredentials(true);
  }

  async function handleVerifyAndBurnHmacToken() {
    const deal = getActiveDeal();
    if (!deal || deal.passBurned === true || state.isBurningPass || !state.rotatingPass) return;

    state.isBurningPass = true;
    dom.btnVerifyBurnToken.disabled = true;
    dom.btnVerifyBurnToken.textContent = 'Sellando pase…';

    const idEnc = encodeURIComponent(deal.id);
    const body = {
      dealId: deal.id,
      token: state.rotatingPass.token,
      consume: true,
    };

    try {
      if (state.offlineDemoMode) {
        markDealPassBurned(deal.id, new Date().toISOString());
        renderAll();
        showToast('Pase HMAC quemado y sellado localmente', 'verified');
        return;
      }

      const res = await apiFetchCandidates([
        { url: `/api/deals/${idEnc}/confirm-handshake`, method: 'POST', body },
        { url: `/api/deals/${idEnc}/verify-hmac`, method: 'POST', body },
        { url: `/api/deals/${idEnc}/verify-token`, method: 'POST', body },
        { url: `/api/deals/${idEnc}/token/verify`, method: 'POST', body },
        { url: '/api/tokens/verify', method: 'POST', body },
      ]);
      const verdict = res.verification || res.result || res;
      if (verdict.valid || res.passBurned === true) {
        markDealPassBurned(deal.id, res.burnedAt || (res.deal && res.deal.burnedAt));
        await ingestServerPayload(res);
        renderAll();
        showToast(
          `Pase HMAC válido (ventana ${verdict.matchedWindow || 'T'}) · Pase quemado y sellado`,
          'verified',
        );
      } else {
        const reason = verdict.reason || 'TOKEN_INVALID';
        if (reason === 'TOKEN_ALREADY_BURNED' || reason === 'TOKEN_ALREADY_USED') {
          markDealPassBurned(deal.id, res.burnedAt);
          renderAll();
        } else {
          dom.btnVerifyBurnToken.disabled = false;
          dom.btnVerifyBurnToken.textContent = 'Quemar / Validar Pase';
        }
        showToast(`Token rechazado: ${reason}`, 'alert');
      }
    } catch (err) {
      const reason = err && err.payload && (err.payload.reason || err.payload.error);
      if (reason === 'TOKEN_ALREADY_BURNED' || reason === 'TOKEN_ALREADY_USED') {
        markDealPassBurned(deal.id, err.payload && err.payload.burnedAt);
        renderAll();
        showToast('El pase de liberación ya fue quemado y sellado', 'alert');
      } else if (reason) {
        dom.btnVerifyBurnToken.disabled = false;
        dom.btnVerifyBurnToken.textContent = 'Quemar / Validar Pase';
        showToast(`Pase HMAC rechazado: ${reason}`, 'alert');
      } else {
        dom.btnVerifyBurnToken.disabled = false;
        dom.btnVerifyBurnToken.textContent = 'Quemar / Validar Pase';
        showToast(err.message || 'Error al validar y quemar el pase', 'alert');
      }
    } finally {
      state.isBurningPass = false;
    }
  }

  async function submitHandshakeConfirmation(deal, payloadBody, methodLabel) {
    const idEnc = encodeURIComponent(deal.id);
    if (state.offlineDemoMode) {
      markDealPassBurned(deal.id, new Date().toISOString(), 'FULFILLED');
      renderAll();
      showToast(`Entrega confirmada (${methodLabel}) y sellada localmente`, 'verified');
      return true;
    }

    const res = await apiFetchCandidates([
      { url: `/api/deals/${idEnc}/confirm-handshake`, method: 'POST', body: payloadBody },
    ]);
    const verdict = res.verification || res.result || res;
    if (verdict.valid || res.passBurned === true || (res.deal && res.deal.state === 'FULFILLED')) {
      markDealPassBurned(
        deal.id,
        res.burnedAt || (res.deal && res.deal.burnedAt),
        (res.deal && res.deal.state) || 'FULFILLED',
      );
      await ingestServerPayload(res);
      renderAll();
      showToast(
        `Entrega confirmada con ${methodLabel} (ventana ${verdict.matchedWindow || 'T'})`,
        'verified',
      );
      return true;
    }

    showToast(`Credencial rechazada: ${verdict.reason || 'TOKEN_INVALID'}`, 'alert');
    return false;
  }

  async function handleConfirmHandshakeWithNip(evt) {
    evt.preventDefault();
    const deal = getActiveDeal();
    if (!deal || !isPassOpenState(deal) || state.isConfirmingNip) return;

    const cleanPin = (dom.providerNipInput.value || '').replace(/\D/g, '').trim();
    if (!/^\d{6}$/.test(cleanPin)) {
      showToast('Ingresa el NIP numérico de 6 dígitos del Cliente', 'alert');
      return;
    }

    state.isConfirmingNip = true;
    if (dom.btnConfirmNip) {
      dom.btnConfirmNip.disabled = true;
      dom.btnConfirmNip.textContent = 'Validando NIP…';
    }

    try {
      const ok = await submitHandshakeConfirmation(
        deal,
        { dealId: deal.id, pin: cleanPin, consume: true },
        'NIP',
      );
      if (ok && dom.providerNipInput) {
        dom.providerNipInput.value = '';
      }
    } catch (err) {
      const reason = err && err.payload && (err.payload.reason || err.payload.error);
      if (reason === 'TOKEN_ALREADY_BURNED' || reason === 'TOKEN_ALREADY_USED') {
        markDealPassBurned(deal.id, err.payload && err.payload.burnedAt, 'FULFILLED');
        renderAll();
        showToast('La entrega ya fue confirmada y sellada previamente', 'alert');
      } else {
        showToast((err && err.message) || `NIP rechazado: ${reason || 'INVÁLIDO'}`, 'alert');
      }
    } finally {
      state.isConfirmingNip = false;
      if (dom.btnConfirmNip) {
        dom.btnConfirmNip.disabled = false;
        dom.btnConfirmNip.textContent = 'Confirmar Entrega con NIP';
      }
    }
  }

  let qrScannerStream = null;
  let qrScannerRaf = null;

  function stopQrScannerCamera() {
    if (qrScannerRaf !== null) {
      window.cancelAnimationFrame(qrScannerRaf);
      qrScannerRaf = null;
    }
    if (qrScannerStream) {
      qrScannerStream.getTracks().forEach((track) => track.stop());
      qrScannerStream = null;
    }
    if (dom.qrScannerVideo) {
      dom.qrScannerVideo.srcObject = null;
    }
    if (dom.qrScannerVideoWrap) {
      dom.qrScannerVideoWrap.hidden = true;
    }
  }

  function closeQrScannerModal() {
    stopQrScannerCamera();
    if (dom.qrScannerModal) {
      dom.qrScannerModal.hidden = true;
    }
  }

  async function openQrScannerModal() {
    const deal = getActiveDeal();
    if (!deal || !isPassOpenState(deal) || !dom.qrScannerModal) return;

    dom.qrScannerModal.hidden = false;
    if (dom.qrScannerPayloadInput) {
      dom.qrScannerPayloadInput.value =
        (state.rotatingPass && state.rotatingPass.qrPayload) || '';
    }

    if (
      navigator.mediaDevices &&
      navigator.mediaDevices.getUserMedia &&
      'BarcodeDetector' in window
    ) {
      try {
        dom.qrScannerStatus.textContent = 'Cámara activa · Apunta al QR rotativo del Proveedor…';
        qrScannerStream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: 'environment' } },
          audio: false,
        });
        dom.qrScannerVideo.srcObject = qrScannerStream;
        dom.qrScannerVideoWrap.hidden = false;
        const detector = new window.BarcodeDetector({ formats: ['qr_code'] });

        const scanLoop = async () => {
          if (!qrScannerStream || !dom.qrScannerVideo || dom.qrScannerModal.hidden) return;
          try {
            const codes = await detector.detect(dom.qrScannerVideo);
            if (codes && codes.length > 0 && codes[0].rawValue) {
              dom.qrScannerPayloadInput.value = codes[0].rawValue;
              stopQrScannerCamera();
              await handleValidateQrPayload();
              return;
            }
          } catch {
            // ignorar frame ilegible
          }
          qrScannerRaf = window.requestAnimationFrame(scanLoop);
        };
        qrScannerRaf = window.requestAnimationFrame(scanLoop);
      } catch {
        dom.qrScannerStatus.textContent =
          'No se pudo abrir la cámara. Pega o valida directamente el payload JSON del QR.';
      }
    } else {
      dom.qrScannerStatus.textContent =
        'Tu navegador no soporta escaneo nativo BarcodeDetector; valida directamente el payload JSON del QR.';
    }
  }

  async function handleValidateQrPayload() {
    const deal = getActiveDeal();
    if (!deal || !isPassOpenState(deal) || state.isValidatingQr) return;

    const qrPayload = ((dom.qrScannerPayloadInput && dom.qrScannerPayloadInput.value) || '').trim();
    if (!qrPayload) {
      showToast('Pega o escanea el payload JSON del QR del Proveedor', 'alert');
      return;
    }

    state.isValidatingQr = true;
    if (dom.btnValidateQrPayload) {
      dom.btnValidateQrPayload.disabled = true;
      dom.btnValidateQrPayload.textContent = 'Validando QR…';
    }

    try {
      const ok = await submitHandshakeConfirmation(
        deal,
        { dealId: deal.id, qrPayload, consume: true },
        'QR HMAC',
      );
      if (ok) {
        closeQrScannerModal();
      }
    } catch (err) {
      const reason = err && err.payload && (err.payload.reason || err.payload.error);
      if (reason === 'TOKEN_ALREADY_BURNED' || reason === 'TOKEN_ALREADY_USED') {
        markDealPassBurned(deal.id, err.payload && err.payload.burnedAt, 'FULFILLED');
        closeQrScannerModal();
        renderAll();
        showToast('La entrega ya fue confirmada y sellada previamente', 'alert');
      } else {
        showToast((err && err.message) || `QR rechazado: ${reason || 'INVÁLIDO'}`, 'alert');
      }
    } finally {
      state.isValidatingQr = false;
      if (dom.btnValidateQrPayload) {
        dom.btnValidateQrPayload.disabled = false;
        dom.btnValidateQrPayload.textContent = 'Validar QR y Sellar Entrega';
      }
    }
  }

  function resetClientForNewDeal() {
    state.activeDealId = '__new__';
    state.compressedEvidence = null;
    state.rotatingPass = null;
    state.lastFetchedHmacKey = '';
    lastReleaseQrPayload = '';
    stopHmacRotation();
    stopCodiQrCountdown();
    stopWebcam();
    closeQrScannerModal();
    if (dom.contractPrompt) dom.contractPrompt.value = '';
    if (dom.codiPhone) dom.codiPhone.value = '';
    if (dom.providerNipInput) dom.providerNipInput.value = '';
    if (state.viewMode === 'provider' || state.viewMode === 'ledger') {
      setViewMode('split');
    }
    renderAll();
    syncUrlQueryParams();
    if (dom.contractPrompt) dom.contractPrompt.focus();
  }

  function getOtherActiveDeals(excludeDealId) {
    const activeStates = new Set([
      'READY_FOR_HANDSHAKE',
      'EVIDENCE_SUBMITTED',
      'FUNDS_LOCKED',
      'AWAITING_CODI',
      'DRAFT',
    ]);
    return state.deals.filter((d) => d.id !== excludeDealId && activeStates.has(d.state));
  }

  function handleProviderNextDeal() {
    const current = getActiveDeal();
    const others = getOtherActiveDeals(current ? current.id : '');
    stopHmacRotation();
    state.compressedEvidence = null;
    state.rotatingPass = null;
    state.lastFetchedHmacKey = '';
    lastReleaseQrPayload = '';
    if (dom.providerNipInput) dom.providerNipInput.value = '';
    state.activeDealId = others.length > 0 ? others[0].id : '__new__';
    renderAll();
    syncUrlQueryParams();
  }

  // Bóveda Ledger: Tamper Test (#EF4444) y Restaurar
  let offlineBackupLedger = null;

  async function handleTamperTest() {
    try {
      const res = await apiFetchCandidates([
        { url: '/api/ledger/tamper-test', method: 'POST', body: {} },
        { url: '/api/ledger/tamper', method: 'POST', body: {} },
        { url: '/api/sandbox/tamper', method: 'POST', body: {} },
        { url: '/api/tamper', method: 'POST', body: {} },
      ]);
      await ingestServerPayload(res);
      showToast('Tamper Test ejecutado: corrupción SHA-256 detectada en el Ledger', 'alert');
    } catch (err) {
      if (state.offlineDemoMode && state.ledger.length > 0) {
        if (!offlineBackupLedger) {
          offlineBackupLedger = JSON.parse(JSON.stringify(state.ledger));
        }
        const targetIdx = state.ledger.length - 1;
        state.ledger[targetIdx] = {
          ...state.ledger[targetIdx],
          amountCents: state.ledger[targetIdx].amountCents + 100,
        };
        await verifyLedgerLocal(state.ledger);
        renderAll();
        showToast(`Bloque #${targetIdx} alterado (+100 ¢) · Ruptura SHA-256 detectada`, 'alert');
      } else {
        showToast(err.message || 'Error al ejecutar Tamper Test', 'alert');
      }
    }
  }

  async function handleRestoreLedger() {
    try {
      const res = await apiFetchCandidates([
        { url: '/api/ledger/reset', method: 'POST', body: {} },
        { url: '/api/ledger/restore', method: 'POST', body: {} },
        { url: '/api/ledger/reset-seed', method: 'POST', body: {} },
        { url: '/api/sandbox/reset', method: 'POST', body: {} },
        { url: '/api/reset', method: 'POST', body: {} },
      ]);
      await ingestServerPayload(res);
      showToast('Integridad criptográfica del Ledger restaurada', 'verified');
    } catch (err) {
      if (state.offlineDemoMode && offlineBackupLedger) {
        state.ledger = JSON.parse(JSON.stringify(offlineBackupLedger));
        offlineBackupLedger = null;
        await verifyLedgerLocal(state.ledger);
        renderAll();
        showToast('Cadena SHA-256 local restaurada al estado íntegro', 'verified');
      } else {
        showToast(err.message || 'No fue posible restaurar el Ledger', 'alert');
      }
    }
  }

  /* ------------------------------------------------------------------------
     12. Renderizado State-Driven UI
     ------------------------------------------------------------------------ */
  function renderAll() {
    renderStepper();
    renderContextBar();
    renderWorkspace();
    renderLedgerStripAndVault();
  }

  function renderStepper() {
    const deal = getActiveDeal();
    // Mapeo de DealState a los 4 nodos del Stepper
    let activeStep = 1;
    let completedThrough = 0;
    let alertStep = 0;

    if (deal) {
      switch (deal.state) {
        case 'DRAFT':
          activeStep = 1;
          completedThrough = 0;
          break;
        case 'AWAITING_CODI':
          activeStep = 2;
          completedThrough = 1;
          break;
        case 'FUNDS_LOCKED':
        case 'EVIDENCE_SUBMITTED':
          activeStep = 3;
          completedThrough = 2;
          break;
        case 'READY_FOR_HANDSHAKE':
          activeStep = 4;
          completedThrough = 3;
          break;
        case 'FULFILLED':
        case 'VERIFIED_RELEASED':
          activeStep = 4;
          completedThrough = 4;
          break;
        case 'REJECTED':
          activeStep = 3;
          completedThrough = 2;
          alertStep = 3;
          break;
        case 'EXPIRED':
          activeStep = 2;
          completedThrough = 1;
          alertStep = 3;
          break;
        default:
          activeStep = 1;
      }
    }

    dom.stepperNodes.forEach((node) => {
      const stepNum = Number(node.dataset.step);
      const isDone = stepNum <= completedThrough;
      const isAlert = alertStep === stepNum;
      const isActive = !isDone && !isAlert && stepNum === activeStep;

      node.classList.toggle('is-done', isDone);
      node.classList.toggle('is-active', isActive);
      node.classList.toggle('is-alert', isAlert);
    });

    dom.stepperRails.forEach((rail) => {
      const railNum = Number(rail.dataset.rail);
      rail.classList.toggle('is-filled', railNum <= completedThrough);
    });
  }

  function renderContextBar() {
    const currentSelection = state.activeDealId;
    dom.dealSelector.textContent = '';

    const newOpt = document.createElement('option');
    newOpt.value = '__new__';
    newOpt.textContent = '+ Nuevo pacto programable';
    dom.dealSelector.appendChild(newOpt);

    state.deals.forEach((deal) => {
      const opt = document.createElement('option');
      opt.value = deal.id;
      const amount = formatCentsMxn(deal.amountCents);
      const shortTitle =
        deal.title && deal.title.length > 38 ? `${deal.title.slice(0, 38)}…` : deal.title || deal.id;
      opt.textContent = `${amount} · ${shortTitle} [${deal.state}]`;
      dom.dealSelector.appendChild(opt);
    });

    dom.dealSelector.value =
      state.deals.some((d) => d.id === currentSelection) ? currentSelection : '__new__';

    const activeDeal = getActiveDeal();
    if (!activeDeal) {
      dom.activeDealMeta.hidden = true;
    } else {
      dom.activeDealMeta.hidden = false;
      dom.activeDealIdText.textContent =
        activeDeal.id.length > 16 ? `${activeDeal.id.slice(0, 14)}…` : activeDeal.id;
      dom.activeDealStatePill.dataset.state = activeDeal.state;
      dom.activeDealStatePill.textContent = formatStateLabel(activeDeal.state);
    }

    if (state.isHandoffDeepLink && activeDeal) {
      dom.handoffBanner.hidden = false;
      dom.handoffBannerText.textContent = `Sesión móvil sincronizada al trato "${activeDeal.title}" (${formatCentsMxn(activeDeal.amountCents)} MXN).`;
    } else {
      dom.handoffBanner.hidden = true;
    }
  }

  function renderWorkspace() {
    renderEmitterPanel();
    renderProviderPanel();
    updateTtlCountdowns();
  }

  let lastRenderedCodiQrKey = '';

  function renderEmitterPanel() {
    const deal = getActiveDeal();

    dom.btnCreateDeal.disabled = state.isCreatingDeal;
    dom.btnCreateDealLabel.textContent = state.isCreatingDeal
      ? 'Estructurando con Gemini 3.5 Flash-lite…'
      : 'Estructurar Pacto & Generar CoDi';

    if (!deal) {
      dom.emitterAmount.innerHTML = '$0.00 <span class="currency-code">MXN</span>';
      dom.emitterStageCompose.hidden = false;
      dom.emitterStageContract.hidden = true;
      dom.emitterStageCodi.hidden = true;
      dom.emitterStageLocked.hidden = true;
      return;
    }

    dom.emitterAmount.textContent = '';
    dom.emitterAmount.append(document.createTextNode(`${formatCentsMxn(deal.amountCents)} `));
    const cur = document.createElement('span');
    cur.className = 'currency-code';
    cur.textContent = 'MXN';
    dom.emitterAmount.appendChild(cur);

    dom.emitterStageCompose.hidden = true;
    dom.emitterStageContract.hidden = false;

    dom.dealTitle.textContent = deal.title || 'Acuerdo condicional PACTUM';
    dom.dealRawPrompt.textContent = deal.rawPrompt || '—';
    scrambleText(dom.emitterChallengeCode, deal.challengeCode || 'PT-00');

    dom.dealCriteriaList.textContent = '';
    (deal.criteria || []).forEach((criterion) => {
      const li = document.createElement('li');
      li.textContent = criterion;
      dom.dealCriteriaList.appendChild(li);
    });

    dom.draftCodiActions.hidden = deal.state !== 'DRAFT';
    dom.btnGenerateCodi.disabled = state.isIssuingCodi;

    // Etapa CoDi
    if (deal.state === 'AWAITING_CODI') {
      dom.emitterStageCodi.hidden = false;
      dom.codiChargeId.textContent = deal.peyChargeId || deal.id;
      startCodiQrCountdown(deal.expiresAt, deal.id);

      const payload =
        deal.qrPayload ||
        JSON.stringify({ dealId: deal.id, amountCents: deal.amountCents, challenge: deal.challengeCode });
      const qrKey = `${deal.id}:${payload}`;

      if (payload.startsWith('data:image/') || /^https?:\/\/.+\.(png|jpg|jpeg|svg|webp)/i.test(payload)) {
        dom.codiQrCanvas.hidden = true;
        dom.codiQrImg.hidden = false;
        dom.codiQrImg.src = payload;
      } else {
        dom.codiQrImg.hidden = true;
        dom.codiQrCanvas.hidden = false;
        if (lastRenderedCodiQrKey !== qrKey) {
          lastRenderedCodiQrKey = qrKey;
          renderQrToCanvas(dom.codiQrCanvas, payload, 184);
        }
      }
    } else {
      dom.emitterStageCodi.hidden = true;
      stopCodiQrCountdown();
    }

    // Etapa Bloqueada / Doble Candado / Auditada / Sellada
    const postLockStates = [
      'FUNDS_LOCKED',
      'EVIDENCE_SUBMITTED',
      'READY_FOR_HANDSHAKE',
      'FULFILLED',
      'VERIFIED_RELEASED',
      'REJECTED',
      'EXPIRED',
    ];
    if (postLockStates.includes(deal.state)) {
      dom.emitterStageLocked.hidden = false;
      if (dom.emitterHandshakeBox) dom.emitterHandshakeBox.hidden = true;
      if (dom.emitterFulfilledSeal) dom.emitterFulfilledSeal.hidden = true;
      if (dom.btnEmitterNewDeal) dom.btnEmitterNewDeal.hidden = true;

      if (deal.state === 'FUNDS_LOCKED' || deal.state === 'EVIDENCE_SUBMITTED') {
        dom.emitterLockIcon.className = 'status-orb status-orb--verified';
        dom.emitterLockOverline.textContent = 'Fondos asegurados en CUSTODIA_ESCROW';
        dom.emitterLockHeadline.textContent =
          deal.state === 'EVIDENCE_SUBMITTED'
            ? 'Gemini Vision auditando evidencia…'
            : 'Bóveda CoDi bloqueada · Esperando evidencia';
        dom.emitterLockDescription.textContent =
          'El Receptor debe enviar fotografía con el código reto físico antes de que concluya el reloj TTL de 300 segundos.';
        dom.emitterTtlBox.hidden = false;
        dom.emitterTtlBarWrap.hidden = false;
        dom.emitterAuditSummary.hidden = true;
        dom.btnViewCertificate.hidden = true;
      } else if (deal.state === 'READY_FOR_HANDSHAKE') {
        dom.emitterLockIcon.className = 'status-orb status-orb--verified';
        dom.emitterLockOverline.textContent = 'Evidencia aprobada · Doble candado activo';
        dom.emitterLockHeadline.textContent = 'Confirma la entrega para liberar fondos';
        dom.emitterLockDescription.textContent =
          'Los fondos permanecen protegidos en CUSTODIA_ESCROW hasta validar tu NIP de 6 dígitos o el QR rotativo del Proveedor.';
        dom.emitterTtlBox.hidden = false;
        dom.emitterTtlBarWrap.hidden = false;
        dom.btnViewCertificate.hidden = true;
        if (dom.emitterHandshakeBox) dom.emitterHandshakeBox.hidden = false;

        if (deal.aiAudit) {
          dom.emitterAuditSummary.hidden = false;
          dom.emitterAuditBadge.dataset.state = 'READY_FOR_HANDSHAKE';
          dom.emitterAuditBadge.textContent = 'APROBADO POR GEMINI';
          dom.emitterAuditConfidence.textContent = `CONFIANZA ${formatConfidence(deal.aiAudit.confidence)}`;
          dom.emitterAuditReasoning.textContent = deal.aiAudit.reasoning || '';
        }
      } else if (deal.state === 'FULFILLED' || deal.state === 'VERIFIED_RELEASED') {
        const isSealed = isDealSealedState(deal);
        dom.emitterLockIcon.className = 'status-orb status-orb--verified';
        dom.emitterLockOverline.textContent = isSealed
          ? 'Doble candado verificado · Ledger SHA-256'
          : 'Liquidación ejecutada en Libro Mayor SHA-256';
        dom.emitterLockHeadline.textContent = isSealed
          ? 'Entrega confirmada y sellada'
          : 'Fondos liberados al Proveedor';
        dom.emitterLockDescription.textContent = isSealed
          ? 'La entrega quedó cerrada definitivamente y los fondos fueron liquidados al Proveedor.'
          : 'La evidencia cumplió los criterios contractuales y la prueba física anti-spoofing.';
        dom.emitterTtlBox.hidden = true;
        dom.emitterTtlBarWrap.hidden = true;
        dom.btnViewCertificate.hidden = false;

        if (isSealed) {
          if (dom.emitterFulfilledSeal) dom.emitterFulfilledSeal.hidden = false;
          if (dom.emitterSealedFolio) {
            dom.emitterSealedFolio.textContent = `FOLIO · PACTUM-${deal.id.toUpperCase()}`;
          }
          if (dom.emitterSealedTimestamp) {
            dom.emitterSealedTimestamp.textContent = deal.burnedAt || deal.updatedAt || '—';
          }
          if (dom.btnEmitterNewDeal) dom.btnEmitterNewDeal.hidden = false;
        }

        if (deal.aiAudit) {
          dom.emitterAuditSummary.hidden = false;
          dom.emitterAuditBadge.dataset.state = deal.state;
          dom.emitterAuditBadge.textContent = isSealed ? 'SELLADO Y LIBERADO' : 'APROBADO POR GEMINI';
          dom.emitterAuditConfidence.textContent = `CONFIANZA ${formatConfidence(deal.aiAudit.confidence)}`;
          dom.emitterAuditReasoning.textContent = deal.aiAudit.reasoning || '';
        }
      } else if (deal.state === 'REJECTED') {
        dom.emitterLockIcon.className = 'status-orb status-orb--alert';
        dom.emitterLockOverline.textContent = 'Evidencia rechazada por auditoría IA';
        dom.emitterLockHeadline.textContent = 'Fondos protegidos sin liberar';
        dom.emitterLockDescription.textContent =
          'Gemini Vision detectó incumplimiento de criterios o ausencia física del código reto.';
        dom.emitterTtlBox.hidden = true;
        dom.emitterTtlBarWrap.hidden = true;
        dom.btnViewCertificate.hidden = true;

        if (deal.aiAudit) {
          dom.emitterAuditSummary.hidden = false;
          dom.emitterAuditBadge.dataset.state = 'REJECTED';
          dom.emitterAuditBadge.textContent = 'RECHAZADO';
          dom.emitterAuditConfidence.textContent = `CONFIANZA ${formatConfidence(deal.aiAudit.confidence)}`;
          dom.emitterAuditReasoning.textContent = deal.aiAudit.reasoning || '';
        }
      } else if (deal.state === 'EXPIRED') {
        dom.emitterLockIcon.className = 'status-orb status-orb--alert';
        dom.emitterLockOverline.textContent = 'Ventana TTL agotada';
        dom.emitterLockHeadline.textContent = 'Trato expirado tras 300s';
        dom.emitterLockDescription.textContent =
          'El tiempo límite de custodia expiró sin liberación.',
        dom.emitterTtlBox.hidden = true;
        dom.emitterTtlBarWrap.hidden = true;
        dom.emitterAuditSummary.hidden = true;
        dom.btnViewCertificate.hidden = true;
      }
    } else {
      dom.emitterStageLocked.hidden = true;
    }
  }

  let lastWaitingHandoffKey = '';

  function renderProviderPanel() {
    const deal = getActiveDeal();

    if (!deal || deal.state === 'DRAFT' || deal.state === 'AWAITING_CODI') {
      dom.providerStageWaiting.hidden = false;
      dom.providerStageCapture.hidden = true;
      dom.providerStageReleased.hidden = true;
      dom.providerStageExpired.hidden = true;
      dom.providerTtlClock.textContent = '—:—';
      dom.providerTtlClock.className = 'ttl-clock mono-num';

      if (!deal) {
        dom.providerWaitingOverline.textContent = 'Sin pacto seleccionado';
        dom.providerWaitingTitle.textContent = 'Esperando estructuración del Emisor';
        dom.providerWaitingCopy.textContent =
          'Crea un pacto en el panel Emisor o selecciona un trato histórico en la barra superior de contexto.';
        dom.providerWaitingHandoff.hidden = true;
      } else {
        dom.providerWaitingOverline.textContent =
          deal.state === 'DRAFT' ? 'Contrato en borrador' : 'Cobro CoDi en curso';
        dom.providerWaitingTitle.textContent = 'Esperando confirmación de custodia CoDi';
        dom.providerWaitingCopy.textContent =
          'En cuanto se verifique el webhook firmado de pago CoDi, este panel abrirá la captura de evidencia mediante Iris Reveal.';
        dom.providerWaitingHandoff.hidden = false;
        const url = buildHandoffUrl(deal.id);
        if (lastWaitingHandoffKey !== url) {
          lastWaitingHandoffKey = url;
          renderQrToCanvas(dom.waitingHandoffQr, url, 118);
        }
      }
      return;
    }

    if (deal.state === 'EXPIRED') {
      dom.providerStageWaiting.hidden = true;
      dom.providerStageCapture.hidden = true;
      dom.providerStageReleased.hidden = true;
      dom.providerStageExpired.hidden = false;
      dom.providerTtlClock.textContent = '00:00';
      dom.providerTtlClock.className = 'ttl-clock mono-num is-urgent';
      return;
    }

    if (
      deal.state === 'READY_FOR_HANDSHAKE' ||
      deal.state === 'FULFILLED' ||
      deal.state === 'VERIFIED_RELEASED'
    ) {
      dom.providerStageWaiting.hidden = true;
      dom.providerStageCapture.hidden = true;
      dom.providerStageExpired.hidden = true;
      dom.providerStageReleased.hidden = false;
      const isSealed = isDealSealedState(deal);
      const isHandshake = deal.state === 'READY_FOR_HANDSHAKE' && !isSealed;

      dom.providerTtlClock.textContent = isHandshake ? 'DOBLE CANDADO' : 'LIQUIDADO';
      dom.providerTtlClock.className = 'ttl-clock mono-num is-verified';

      if (deal.aiAudit) {
        dom.providerAuditConfidence.textContent = `CONFIANZA ${formatConfidence(deal.aiAudit.confidence)}`;
        dom.providerAuditReasoning.textContent =
          deal.aiAudit.reasoning || deal.aiAudit.certificateText || 'Evidencia validada por Gemini Vision.';
      }

      if (isSealed) {
        stopHmacRotation();
        renderBurnedPassSeal(deal);
      } else {
        if (dom.releasePassStatePill) {
          dom.releasePassStatePill.dataset.state = deal.state;
          dom.releasePassStatePill.textContent = isHandshake ? 'DOBLE CANDADO' : 'LIBERADO';
        }
        if (dom.releaseQrCanvas) dom.releaseQrCanvas.hidden = false;
        if (dom.releaseBurnedSeal) dom.releaseBurnedSeal.hidden = true;
        if (dom.hmacCountdownLabel) dom.hmacCountdownLabel.textContent = 'Rotación HMAC';
        if (dom.btnCopyHmac) dom.btnCopyHmac.disabled = false;
        if (dom.providerNipForm) dom.providerNipForm.hidden = !isHandshake;
        if (dom.btnProviderNextDeal) dom.btnProviderNextDeal.hidden = true;
        if (dom.providerActiveOrdersBox) dom.providerActiveOrdersBox.hidden = true;
        if (dom.btnVerifyBurnToken) {
          dom.btnVerifyBurnToken.hidden = isHandshake;
          dom.btnVerifyBurnToken.disabled = state.isBurningPass;
          dom.btnVerifyBurnToken.textContent = state.isBurningPass
            ? 'Sellando pase…'
            : 'Quemar / Validar Pase';
        }
        refreshRotatingReleasePass(deal);
        renderReleasePassCredentials(false);
        startHmacRotation();
        updateHmacRingProgress();
      }
      return;
    }

    stopHmacRotation();

    // Estados FUNDS_LOCKED, EVIDENCE_SUBMITTED o REJECTED
    const isRejectedTerminal = deal.state === 'REJECTED';
    dom.providerStageWaiting.hidden = true;
    dom.providerStageReleased.hidden = true;
    dom.providerStageExpired.hidden = true;
    dom.providerStageCapture.hidden = false;

    if (isRejectedTerminal) {
      dom.providerTtlClock.textContent = 'RECHAZADO';
      dom.providerTtlClock.className = 'ttl-clock mono-num is-urgent';
    }

    if (dom.captureControlsGrid) {
      dom.captureControlsGrid.hidden = isRejectedTerminal;
    }
    if (dom.captureHandoffStrip) {
      dom.captureHandoffStrip.style.display = isRejectedTerminal ? 'none' : '';
    }

    scrambleText(dom.providerChallengeCode, deal.challengeCode || 'PT-00');

    dom.providerCriteriaList.textContent = '';
    (deal.criteria || []).forEach((c) => {
      const li = document.createElement('li');
      li.textContent = c;
      dom.providerCriteriaList.appendChild(li);
    });

    const previewSrc =
      (state.compressedEvidence && state.compressedEvidence.dataUrl) ||
      deal.evidenceImageBase64 ||
      '';

    if (previewSrc) {
      dom.evidencePreviewStage.hidden = false;
      dom.evidencePreviewImg.src = previewSrc;

      if (state.compressedEvidence) {
        const kb = Math.max(1, Math.round(state.compressedEvidence.byteLength / 1024));
        dom.compressionMeta.textContent = `JPEG 0.75 · ${state.compressedEvidence.width}×${state.compressedEvidence.height}PX · ${kb} KB`;
      } else {
        dom.compressionMeta.textContent = 'JPEG 0.75 · EVIDENCIA REGISTRADA';
      }

      const scanning = state.isAuditingEvidence || deal.state === 'EVIDENCE_SUBMITTED';
      dom.laserScannerOverlay.hidden = !scanning;
      dom.btnSubmitEvidence.hidden = isRejectedTerminal;
      dom.btnClearEvidence.hidden = isRejectedTerminal;
      dom.btnSubmitEvidence.disabled = isRejectedTerminal || scanning || !state.compressedEvidence;
      dom.btnClearEvidence.disabled = isRejectedTerminal || scanning;
      dom.btnSubmitEvidenceText.textContent = scanning
        ? 'Auditando con Gemini 3.5 Flash-lite…'
        : 'Auditar Evidencia & Liberar Fondos';
    } else {
      dom.evidencePreviewStage.hidden = true;
      dom.laserScannerOverlay.hidden = true;
    }

    if (deal.state === 'REJECTED' && deal.aiAudit) {
      dom.providerRejectionAlert.hidden = false;
      dom.rejectedConfidence.textContent = `CONFIANZA ${formatConfidence(deal.aiAudit.confidence)}`;
      dom.rejectedReasoning.textContent = deal.aiAudit.reasoning || 'La fotografía no superó la validación.';
    } else {
      dom.providerRejectionAlert.hidden = true;
    }
  }

  let lastReleaseQrPayload = '';

  function renderBurnedPassSeal(deal) {
    if (dom.releasePassStatePill) {
      dom.releasePassStatePill.dataset.state = 'FULFILLED';
      dom.releasePassStatePill.textContent = 'SELLADO';
    }
    if (dom.releaseQrCanvas) dom.releaseQrCanvas.hidden = true;
    if (dom.releaseBurnedSeal) dom.releaseBurnedSeal.hidden = false;
    if (dom.releaseBurnedFolio) {
      dom.releaseBurnedFolio.textContent = `FOLIO · PACTUM-${deal.id.toUpperCase()}`;
    }
    if (dom.releaseBurnedTimestamp) {
      dom.releaseBurnedTimestamp.textContent = deal.burnedAt || deal.updatedAt || '—';
    }
    if (dom.hmacRingProgress) {
      dom.hmacRingProgress.style.strokeDashoffset = '0';
      dom.hmacRingProgress.classList.remove('is-rotating-soon');
    }
    if (dom.hmacCountdownLabel) dom.hmacCountdownLabel.textContent = 'Estado pase';
    if (dom.hmacCountdownText) dom.hmacCountdownText.textContent = 'SELLADO';
    if (dom.releaseNumericCode) dom.releaseNumericCode.textContent = 'SELLADO';
    if (dom.releaseHmacShort) {
      dom.releaseHmacShort.textContent = 'QUEMADO';
      dom.releaseHmacShort.title = 'Entrega confirmada y sellada';
    }
    if (dom.btnCopyHmac) dom.btnCopyHmac.disabled = true;
    if (dom.providerNipForm) dom.providerNipForm.hidden = true;
    if (dom.btnVerifyBurnToken) {
      dom.btnVerifyBurnToken.hidden = true;
      dom.btnVerifyBurnToken.disabled = true;
      dom.btnVerifyBurnToken.textContent = 'Entrega Confirmada y Sellada';
    }
    if (dom.btnProviderNextDeal) dom.btnProviderNextDeal.hidden = false;

    if (dom.providerActiveOrdersBox && dom.providerActiveDealSelect) {
      const others = getOtherActiveDeals(deal.id);
      if (others.length > 0) {
        dom.providerActiveOrdersBox.hidden = false;
        dom.providerActiveDealSelect.textContent = '';
        const placeholder = document.createElement('option');
        placeholder.value = '';
        placeholder.textContent = `Seleccionar otro pedido activo (${others.length})`;
        dom.providerActiveDealSelect.appendChild(placeholder);
        others.forEach((item) => {
          const opt = document.createElement('option');
          opt.value = item.id;
          opt.textContent = `${formatCentsMxn(item.amountCents)} · ${item.title || item.id} [${item.state}]`;
          dom.providerActiveDealSelect.appendChild(opt);
        });
      } else {
        dom.providerActiveOrdersBox.hidden = true;
      }
    }
  }

  function renderReleasePassCredentials(forceCipher) {
    if (!state.rotatingPass) return;
    scrambleText(dom.releaseNumericCode, state.rotatingPass.numericCode, 220, forceCipher);
    if (dom.emitterHandshakeNip) {
      scrambleText(dom.emitterHandshakeNip, state.rotatingPass.numericCode, 220, forceCipher);
    }
    scrambleText(
      dom.releaseHmacShort,
      truncateHash(state.rotatingPass.token),
      220,
      forceCipher,
    );
    dom.releaseHmacShort.title = state.rotatingPass.token;

    if (lastReleaseQrPayload !== state.rotatingPass.qrPayload) {
      lastReleaseQrPayload = state.rotatingPass.qrPayload;
      renderQrToCanvas(dom.releaseQrCanvas, state.rotatingPass.qrPayload, 148);
    }
  }

  function renderLedgerStripAndVault() {
    const entries = state.ledger;
    const report = state.integrityReport || {
      valid: true,
      totalEntries: entries.length,
      headHash: entries.length > 0 ? entries[entries.length - 1].hash : null,
      brokenAtIndex: null,
      balances: computeBalancesLocal(entries),
      issues: [],
    };

    const isValid = Boolean(report.valid);
    const headEntry = entries.length > 0 ? entries[entries.length - 1] : null;
    const headHash = headEntry ? headEntry.hash : GENESIS_PREV_HASH;

    // Tira Compacta
    dom.ledgerStrip.classList.toggle('is-tampered', !isValid);
    dom.stripIntegrityPill.dataset.valid = String(isValid);
    dom.stripIntegrityText.textContent = isValid
      ? 'CADENA ÍNTEGRA · SHA-256'
      : `ALERTA TAMPER · BLOQUE #${report.brokenAtIndex ?? '!'}`;

    dom.stripBlockCount.textContent = `${entries.length} ${entries.length === 1 ? 'BLOQUE' : 'BLOQUES'}`;
    dom.stripLatestPosting.textContent = headEntry
      ? `#${headEntry.index} ${headEntry.event} · ${headEntry.debitAccount} → ${headEntry.creditAccount} (${formatCentsMxn(headEntry.amountCents)} MXN)`
      : 'Libro mayor inicializando…';

    scrambleText(dom.stripLatestHash, truncateHash(headHash));
    dom.stripLatestHash.title = headHash;

    // Bóveda Completa
    dom.ledgerVaultCard.classList.toggle('is-tampered', !isValid);
    dom.vaultIntegrityBadge.dataset.valid = String(isValid);
    dom.vaultIntegrityText.textContent = isValid
      ? 'CADENA SHA-256 VERIFICADA'
      : `CORRUPCIÓN DETECTADA EN #${report.brokenAtIndex ?? '!'}`;

    dom.vaultTamperBanner.hidden = isValid;
    if (!isValid && report.issues && report.issues.length > 0) {
      dom.vaultTamperDetail.textContent = report.issues.map((i) => i.message).join(' · ');
    }

    const balances = report.balances || computeBalancesLocal(entries);
    dom.metricTotalBlocks.textContent = String(entries.length);
    dom.metricEscrowBalance.textContent = `${formatCentsMxn(balances.CUSTODIA_ESCROW)} MXN`;
    dom.metricReleasedTotal.textContent = `${formatCentsMxn(balances.PROVEEDOR_LIBERADO)} MXN`;
    dom.metricZeroSum.textContent = `${balances.totalSumCents} ¢`;

    // Lista de bloques (más recientes arriba para inspección inmediata)
    dom.ledgerEntriesList.textContent = '';
    const ordered = entries.slice().reverse();

    ordered.forEach((entry) => {
      const isCorrupted = state.corruptedIndices.has(entry.index);
      const row = document.createElement('article');
      row.className = `ledger-block-row${isCorrupted ? ' is-corrupted' : ''}`;

      // Columna 1: Índice
      const idxBadge = document.createElement('div');
      idxBadge.className = 'ledger-block-index';
      idxBadge.textContent = `#${String(entry.index).padStart(3, '0')}`;

      // Columna 2: Evento & Doble Partida
      const postCol = document.createElement('div');
      postCol.className = 'ledger-posting-col';

      const eventLine = document.createElement('div');
      eventLine.className = 'ledger-event-line';

      const evName = document.createElement('span');
      evName.className = 'ledger-event-name';
      evName.textContent = entry.event;

      const dealTag = document.createElement('span');
      dealTag.className = 'overline';
      dealTag.textContent = entry.dealId;

      eventLine.append(evName, dealTag);

      const flow = document.createElement('div');
      flow.className = 'ledger-accounts-flow';
      flow.textContent = `DÉBITO ${entry.debitAccount} → CRÉDITO ${entry.creditAccount}`;

      const timeLine = document.createElement('span');
      timeLine.className = 'overline';
      timeLine.textContent = `${entry.timestamp} · req:${entry.requestId}`;

      postCol.append(eventLine, flow, timeLine);

      // Columna 3: Hashes prevHash & hash con botón copiar
      const hashesCol = document.createElement('div');
      hashesCol.className = 'ledger-hashes-col';

      const makeHashLine = (label, fullHash) => {
        const line = document.createElement('div');
        line.className = 'hash-row';
        const lbl = document.createElement('span');
        lbl.className = 'overline';
        lbl.textContent = label;

        const code = document.createElement('code');
        code.className = 'hash-code mono-num';
        code.title = fullHash;
        code.textContent = truncateHash(fullHash);

        const copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'btn-icon-copy';
        copyBtn.textContent = 'Copiar';
        copyBtn.addEventListener('click', () => {
          scrambleText(code, truncateHash(fullHash), 220, true);
          copyToClipboard(fullHash, `${label.toUpperCase()} SHA-256 copiado`);
        });

        line.append(lbl, code, copyBtn);
        return line;
      };

      hashesCol.append(
        makeHashLine('hash', entry.hash),
        makeHashLine('prev', entry.prevHash),
      );

      // Columna 4: Monto e Integridad del Bloque
      const amountCol = document.createElement('div');
      amountCol.className = 'ledger-amount-col';

      const amt = document.createElement('div');
      amt.className = 'ledger-amount-val';
      amt.textContent = `${formatCentsMxn(entry.amountCents)} MXN`;

      const statusSpan = document.createElement('span');
      statusSpan.className = `overline ${isCorrupted ? 'alert-overline' : 'verified-overline'}`;
      statusSpan.textContent = isCorrupted
        ? 'HASH CORRUPTO'
        : `${entry.amountCents} ¢ · SHA-256 OK`;

      amountCol.append(amt, statusSpan);

      row.append(idxBadge, postCol, hashesCol, amountCol);
      dom.ledgerEntriesList.appendChild(row);
    });
  }

  /* ------------------------------------------------------------------------
     13. Relojes en Tiempo Real (300s CoDi QR / Escrow TTL + 30s Anillo SVG HMAC)
     ------------------------------------------------------------------------ */
  let codiQrTimerInterval = null;
  let activeCodiTimerKey = '';

  function stopCodiQrCountdown() {
    if (codiQrTimerInterval !== null) {
      window.clearInterval(codiQrTimerInterval);
      codiQrTimerInterval = null;
    }
    activeCodiTimerKey = '';
  }

  function updateCodiQrClockText(expiresAt) {
    if (!dom.codiTtlClock) return false;
    const expiresMs = Date.parse(expiresAt || '');
    if (Number.isNaN(expiresMs)) {
      dom.codiTtlClock.textContent = formatSecondsClock(ESCROW_TTL_SECONDS);
      dom.codiTtlClock.classList.remove('is-urgent');
      return false;
    }

    const remainingSec = Math.max(0, (expiresMs - Date.now()) / 1000);
    dom.codiTtlClock.textContent = remainingSec > 0 ? formatSecondsClock(remainingSec) : '00:00';
    dom.codiTtlClock.classList.toggle('is-urgent', remainingSec <= 30);
    return remainingSec > 0;
  }

  function startCodiQrCountdown(expiresAt, dealId = '') {
    if (!expiresAt) {
      stopCodiQrCountdown();
      updateCodiQrClockText('');
      return;
    }

    const timerKey = `${dealId}:${expiresAt}`;
    if (codiQrTimerInterval !== null && activeCodiTimerKey === timerKey) {
      return;
    }

    stopCodiQrCountdown();
    activeCodiTimerKey = timerKey;

    if (!updateCodiQrClockText(expiresAt)) {
      activeCodiTimerKey = '';
      return;
    }

    codiQrTimerInterval = window.setInterval(() => {
      if (!updateCodiQrClockText(expiresAt)) {
        stopCodiQrCountdown();
      }
    }, 1000);
  }

  function updateTtlCountdowns() {
    const deal = getActiveDeal();
    if (!deal) return;

    const timedStates = ['FUNDS_LOCKED', 'EVIDENCE_SUBMITTED', 'READY_FOR_HANDSHAKE'];
    if (!timedStates.includes(deal.state) || !deal.expiresAt) {
      return;
    }

    const expiresMs = Date.parse(deal.expiresAt);
    if (Number.isNaN(expiresMs)) return;

    const remainingSec = Math.max(0, (expiresMs - Date.now()) / 1000);
    const formatted = formatSecondsClock(remainingSec);
    const isUrgent = remainingSec <= 30;

    dom.emitterTtlClock.textContent = formatted;
    dom.emitterTtlClock.classList.toggle('is-urgent', isUrgent);

    dom.providerTtlClock.textContent = formatted;
    dom.providerTtlClock.className = `ttl-clock mono-num${isUrgent ? ' is-urgent' : ''}`;

    const ratio = Math.max(0, Math.min(1, remainingSec / ESCROW_TTL_SECONDS));
    dom.emitterTtlBar.style.transform = `scaleX(${ratio})`;
    dom.emitterTtlBar.classList.toggle('is-urgent', isUrgent);
  }

  let hmacRotationInterval = null;

  function stopHmacRotation() {
    if (hmacRotationInterval !== null) {
      window.clearInterval(hmacRotationInterval);
      hmacRotationInterval = null;
    }
  }

  function startHmacRotation() {
    if (hmacRotationInterval !== null) return;
    hmacRotationInterval = window.setInterval(() => {
      updateHmacRingProgress();
    }, 250);
  }

  function updateHmacRingProgress() {
    const deal = getActiveDeal();
    if (!isPassOpenState(deal)) {
      stopHmacRotation();
      return;
    }

    const nowMs = Date.now();
    const windowMs = HMAC_WINDOW_SECONDS * 1000;
    const elapsedMs = nowMs % windowMs;
    const remainingMs = windowMs - elapsedMs;
    const remainingSec = Math.max(1, Math.ceil(remainingMs / 1000));
    const fractionRemaining = remainingMs / windowMs;

    const dashOffset = RING_CIRCUMFERENCE * (1 - fractionRemaining);
    dom.hmacRingProgress.style.strokeDashoffset = dashOffset.toFixed(2);
    dom.hmacRingProgress.classList.toggle('is-rotating-soon', remainingSec <= 5);
    const label = `${String(remainingSec).padStart(2, '0')}s`;
    dom.hmacCountdownText.textContent = label;
    if (dom.emitterHandshakeCountdown) {
      dom.emitterHandshakeCountdown.textContent = label;
    }

    const currentWindow = Math.floor(nowMs / windowMs);
    if (!state.rotatingPass || state.rotatingPass.windowIndex !== currentWindow) {
      refreshRotatingReleasePass(deal);
    }
  }

  /* ------------------------------------------------------------------------
     14. Modales: Acta Foliada & Handoff QR Móvil
     ------------------------------------------------------------------------ */
  function findDealSettlementHash(dealId) {
    for (let i = state.ledger.length - 1; i >= 0; i -= 1) {
      if (state.ledger[i].dealId === dealId) {
        return state.ledger[i].hash;
      }
    }
    return state.ledger.length > 0 ? state.ledger[state.ledger.length - 1].hash : GENESIS_PREV_HASH;
  }

  function openActaModal() {
    const deal = getActiveDeal();
    if (!deal) return;

    const settlementHash = findDealSettlementHash(deal.id);
    dom.actaFolioNumber.textContent = `FOLIO · PACTUM-${deal.id.toUpperCase()}`;
    dom.actaAmount.textContent = `${formatCentsMxn(deal.amountCents)} MXN`;
    dom.actaDealTitle.textContent = deal.title || '—';
    dom.actaTimestamp.textContent = deal.updatedAt || deal.createdAt || new Date().toISOString();
    dom.actaChallenge.textContent = `${deal.challengeCode} · DETECTADO EN ESCENA`;
    dom.actaConfidence.textContent = deal.aiAudit
      ? formatConfidence(deal.aiAudit.confidence)
      : '100%';
    dom.actaCertificateText.textContent =
      (deal.aiAudit && (deal.aiAudit.certificateText || deal.aiAudit.reasoning)) ||
      'Liquidación condicional auditada y asentada en libro mayor encadenado por SHA-256.';

    dom.actaLedgerHash.title = settlementHash;
    dom.actaModal.hidden = false;
    scrambleText(dom.actaLedgerHash, truncateHash(settlementHash), 220, true);
  }

  function closeActaModal() {
    dom.actaModal.hidden = true;
  }

  let cachedHorizontalLogoDataUrl = null;

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function loadImageForPrint(src) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.crossOrigin = 'anonymous';
      const timer = setTimeout(() => {
        reject(new Error('Timeout cargando logotipo'));
      }, 4000);
      img.onload = () => {
        clearTimeout(timer);
        if (img.naturalWidth > 0 && img.naturalHeight > 0) {
          resolve(img);
        } else {
          reject(new Error('Imagen de logotipo vacía'));
        }
      };
      img.onerror = () => {
        clearTimeout(timer);
        reject(new Error('Error cargando logotipo'));
      };
      img.src = src;
    });
  }

  function convertLogoImageToDataUrl(img) {
    const srcW = img.naturalWidth;
    const srcH = img.naturalHeight;
    if (!srcW || !srcH) {
      throw new Error('Dimensiones de logotipo inválidas');
    }

    let cropX = 0;
    let cropY = 0;
    let cropW = srcW;
    let cropH = srcH;

    // Recortar margen transparente para que height: 36px muestre el wordmark nítido y proporcionado
    try {
      const probeCanvas = document.createElement('canvas');
      probeCanvas.width = srcW;
      probeCanvas.height = srcH;
      const probeCtx = probeCanvas.getContext('2d');
      if (probeCtx) {
        probeCtx.drawImage(img, 0, 0, srcW, srcH);
        const { data } = probeCtx.getImageData(0, 0, srcW, srcH);
        let minX = srcW;
        let minY = srcH;
        let maxX = -1;
        let maxY = -1;
        const step = srcW > 1024 || srcH > 1024 ? 4 : 1;

        for (let y = 0; y < srcH; y += step) {
          const rowOffset = y * srcW * 4;
          for (let x = 0; x < srcW; x += step) {
            if (data[rowOffset + x * 4 + 3] > 20) {
              if (x < minX) minX = x;
              if (x > maxX) maxX = x;
              if (y < minY) minY = y;
              if (y > maxY) maxY = y;
            }
          }
        }

        if (maxX >= minX && maxY >= minY) {
          const pad = Math.max(8, step * 3);
          cropX = Math.max(0, minX - pad);
          cropY = Math.max(0, minY - pad);
          cropW = Math.min(srcW - cropX, maxX - minX + pad * 2);
          cropH = Math.min(srcH - cropY, maxY - minY + pad * 2);
        }
      }
    } catch {
      // Si getImageData no está disponible, usar el lienzo completo
    }

    const targetH = Math.min(cropH, 216);
    const targetW = Math.max(1, Math.round((cropW / cropH) * targetH));
    const outCanvas = document.createElement('canvas');
    outCanvas.width = targetW;
    outCanvas.height = targetH;
    const outCtx = outCanvas.getContext('2d');
    if (!outCtx) {
      throw new Error('Contexto canvas no disponible');
    }
    outCtx.imageSmoothingEnabled = true;
    outCtx.imageSmoothingQuality = 'high';
    outCtx.drawImage(img, cropX, cropY, cropW, cropH, 0, 0, targetW, targetH);
    return outCanvas.toDataURL('image/png');
  }

  async function getHorizontalLogoDataUrl() {
    if (cachedHorizontalLogoDataUrl) {
      return cachedHorizontalLogoDataUrl;
    }

    const fallbackUrl = `${window.location.origin}/assets/pactum-horizontal.png`;

    try {
      const existingLogo = document.querySelector('.brand-logo-horizontal');
      const img =
        existingLogo && existingLogo.complete && existingLogo.naturalWidth > 0
          ? existingLogo
          : await loadImageForPrint('/assets/pactum-horizontal.png');
      const dataUrl = convertLogoImageToDataUrl(img);
      if (dataUrl && dataUrl.startsWith('data:image/')) {
        cachedHorizontalLogoDataUrl = dataUrl;
        return dataUrl;
      }
    } catch {
      // Fallback a URL absoluta del mismo origen
    }

    return fallbackUrl;
  }

  async function printActaFoliada() {
    const deal = getActiveDeal();
    if (!deal) return;

    const settlementHash = findDealSettlementHash(deal.id);
    const folio = `FOLIO · PACTUM-${deal.id.toUpperCase()}`;
    const amount = `${formatCentsMxn(deal.amountCents)} MXN`;
    const dealTitle = deal.title || '—';
    const timestamp = deal.updatedAt || deal.createdAt || new Date().toISOString();
    const challenge = `${deal.challengeCode} · DETECTADO EN ESCENA`;
    const confidence = deal.aiAudit ? formatConfidence(deal.aiAudit.confidence) : '100%';
    const certificateText =
      (deal.aiAudit && (deal.aiAudit.certificateText || deal.aiAudit.reasoning)) ||
      'Liquidación condicional auditada y asentada en libro mayor encadenado por SHA-256.';
    const stateLabel = formatStateLabel(deal.state);

    const logoSrc = await getHorizontalLogoDataUrl();
    const printWindow = window.open('', '_blank', 'width=900,height=1100');

    if (!printWindow) {
      showToast('Ventana emergente bloqueada; usando impresión directa del navegador.', 'alert');
      window.print();
      return;
    }

    const printHtml = `<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <title>${escapeHtml(folio)} — Acta Foliada PACTUM</title>
  <style>
    @page {
      size: auto;
      margin: 0;
    }

    * {
      box-sizing: border-box;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }

    html,
    body {
      margin: 0;
      padding: 0;
      background: #080612;
      color: #F8FAFC;
      font-family: 'Plus Jakarta Sans', system-ui, -apple-system, 'Segoe UI', sans-serif;
      -webkit-font-smoothing: antialiased;
    }

    .acta-page {
      min-height: 100vh;
      padding: 40px 44px;
      background:
        radial-gradient(circle at 12% 0%, rgba(124, 58, 237, 0.24), transparent 44%),
        radial-gradient(circle at 88% 100%, rgba(91, 33, 182, 0.2), transparent 42%),
        #080612;
      display: flex;
      flex-direction: column;
      gap: 24px;
    }

    .acta-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      padding-bottom: 18px;
      border-bottom: 1px solid rgba(168, 85, 247, 0.28);
    }

    .acta-logo {
      height: 36px;
      width: auto;
      display: block;
      object-fit: contain;
    }

    .acta-header-meta {
      text-align: right;
    }

    .overline {
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      color: #c4b5fd;
    }

    .verified-overline {
      color: #34d399;
    }

    .mono {
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-variant-numeric: tabular-nums;
    }

    .acta-title-block {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .acta-title {
      margin: 0;
      font-family: 'Space Grotesk', 'Plus Jakarta Sans', system-ui, sans-serif;
      font-size: 28px;
      line-height: 1.15;
      letter-spacing: -0.025em;
      color: #F8FAFC;
    }

    .acta-folio {
      margin: 0;
      font-size: 12px;
      letter-spacing: 0.08em;
      color: #e9d5ff;
    }

    .acta-amount-card {
      padding: 24px;
      border-radius: 16px;
      background: rgba(17, 13, 34, 0.92);
      border: 1px solid rgba(16, 185, 129, 0.42);
      text-align: center;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 10px;
    }

    .acta-amount-value {
      font-size: 36px;
      font-weight: 700;
      letter-spacing: -0.02em;
      color: #F8FAFC;
    }

    .state-pill {
      display: inline-block;
      padding: 5px 12px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.06em;
      color: #6ee7b7;
      background: rgba(16, 185, 129, 0.16);
      border: 1px solid rgba(16, 185, 129, 0.42);
    }

    .acta-grid {
      margin: 0;
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 14px;
    }

    .acta-item {
      padding: 14px 16px;
      border-radius: 12px;
      background: rgba(17, 13, 34, 0.86);
      border: 1px solid rgba(168, 85, 247, 0.22);
    }

    .acta-item dd {
      margin: 6px 0 0;
      font-size: 14px;
      font-weight: 600;
      color: #F8FAFC;
      overflow-wrap: break-word;
    }

    .acta-box {
      padding: 16px 18px;
      border-radius: 12px;
      background: rgba(17, 13, 34, 0.86);
      border: 1px solid rgba(168, 85, 247, 0.24);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .acta-box p {
      margin: 0;
      font-size: 14px;
      line-height: 1.55;
      color: #e2e8f0;
    }

    .acta-hash {
      margin: 0;
      padding: 10px 12px;
      border-radius: 8px;
      background: rgba(8, 6, 18, 0.82);
      border: 1px solid rgba(168, 85, 247, 0.28);
      font-size: 12px;
      color: #e9d5ff;
      word-break: break-all;
    }

    .acta-footer {
      margin-top: auto;
      padding-top: 16px;
      border-top: 1px solid rgba(168, 85, 247, 0.2);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      font-size: 11px;
      color: #9e8fc4;
    }

    @media print {
      * {
        -webkit-print-color-adjust: exact !important;
        print-color-adjust: exact !important;
      }

      body {
        background: #080612 !important;
        color: #F8FAFC !important;
      }
    }
  </style>
</head>
<body>
  <main class="acta-page">
    <header class="acta-header">
      <img id="acta-print-logo" src="${escapeHtml(logoSrc)}" alt="PACTUM" class="acta-logo" style="height: 36px; width: auto;">
      <div class="acta-header-meta">
        <div class="overline verified-overline">Certificado criptográfico de liquidación</div>
        <div class="acta-folio mono">${escapeHtml(folio)}</div>
      </div>
    </header>

    <section class="acta-title-block">
      <h1 class="acta-title">Acta Foliada de Liquidación Condicional</h1>
      <p class="acta-folio mono">${escapeHtml(timestamp)}</p>
    </section>

    <section class="acta-amount-card">
      <span class="overline">Importe liquidado sin contracargo</span>
      <div class="acta-amount-value mono">${escapeHtml(amount)}</div>
      <span class="state-pill">${escapeHtml(stateLabel)}</span>
    </section>

    <dl class="acta-grid">
      <div class="acta-item">
        <dt class="overline">Concepto del pacto</dt>
        <dd>${escapeHtml(dealTitle)}</dd>
      </div>
      <div class="acta-item">
        <dt class="overline">Timestamp UTC</dt>
        <dd class="mono">${escapeHtml(timestamp)}</dd>
      </div>
      <div class="acta-item">
        <dt class="overline">Código reto verificado</dt>
        <dd class="mono">${escapeHtml(challenge)}</dd>
      </div>
      <div class="acta-item">
        <dt class="overline">Confianza Visión IA</dt>
        <dd class="mono">${escapeHtml(confidence)}</dd>
      </div>
    </dl>

    <section class="acta-box">
      <span class="overline">Dictamen pericial · Gemini 3.5 Flash-lite</span>
      <p>${escapeHtml(certificateText)}</p>
    </section>

    <section class="acta-box">
      <span class="overline">Sello en Libro Mayor SHA-256</span>
      <code class="acta-hash mono">${escapeHtml(settlementHash)}</code>
    </section>

    <footer class="acta-footer">
      <span>PACTUM · Programmable Escrow &amp; Conditional Settlement Engine</span>
      <span class="mono">SHA-256 VERIFIED</span>
    </footer>
  </main>

  <script>
    (function () {
      var printed = false;
      var img = document.getElementById('acta-print-logo');
      var fallbackTimer = setTimeout(triggerPrint, 300);

      function triggerPrint() {
        if (printed) return;
        printed = true;
        clearTimeout(fallbackTimer);
        window.focus();
        window.print();
      }

      if (!img || (img.complete && img.naturalWidth > 0)) {
        setTimeout(triggerPrint, 30);
      } else {
        img.onload = triggerPrint;
        img.onerror = triggerPrint;
      }
    })();
  <\/script>
</body>
</html>`;

    printWindow.document.open();
    printWindow.document.write(printHtml);
    printWindow.document.close();
  }

  function openHandoffModal() {
    const deal = getActiveDeal();
    if (!deal) {
      showToast('Estructura primero un trato para generar su enlace de Handoff móvil.', 'default');
      return;
    }
    const url = buildHandoffUrl(deal.id);
    dom.handoffUrlInput.value = url;
    dom.handoffModal.hidden = false;
    renderQrToCanvas(dom.modalHandoffQr, url, 196);
  }

  function closeHandoffModal() {
    dom.handoffModal.hidden = true;
  }

  /* ------------------------------------------------------------------------
     15. Eventos, Atajos 1-4, Dial Magnético y Deep-Link /?deal=<id>&view=provider
     ------------------------------------------------------------------------ */
  function bindEvents() {
    // Command Deck clicks
    dom.deckButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        setViewMode(btn.dataset.view);
      });
    });

    // Atracción magnética sutil en el Command Deck
    if (dom.deckTrack) {
      dom.deckTrack.addEventListener('pointermove', (evt) => {
        if (prefersReducedMotion()) return;
        const activeBtn = dom.deckButtons.find((b) => b.dataset.view === state.viewMode);
        if (!activeBtn) return;
        const rect = activeBtn.getBoundingClientRect();
        const centerX = rect.left + rect.width / 2;
        const centerY = rect.top + rect.height / 2;
        const pullX = Math.max(-8, Math.min(8, (evt.clientX - centerX) * 0.06));
        const pullY = Math.max(-2, Math.min(2, (evt.clientY - centerY) * 0.06));
        dom.commandDeck.style.setProperty('--magnet-x', `${pullX.toFixed(1)}px`);
        dom.commandDeck.style.setProperty('--magnet-y', `${pullY.toFixed(1)}px`);
      });

      dom.deckTrack.addEventListener('pointerleave', () => {
        dom.commandDeck.style.setProperty('--magnet-x', '0px');
        dom.commandDeck.style.setProperty('--magnet-y', '0px');
      });
    }

    window.addEventListener('resize', () => {
      updateMagneticDial();
    });

    // Atajos de teclado 1-4 y Escape
    document.addEventListener('keydown', (evt) => {
      if (evt.key === 'Escape') {
        if (!dom.actaModal.hidden) {
          closeActaModal();
          return;
        }
        if (!dom.handoffModal.hidden) {
          closeHandoffModal();
          return;
        }
        if (state.viewMode === 'ledger') {
          setViewMode(state.lastWorkspaceView || 'split');
          return;
        }
      }

      const tag = (evt.target && evt.target.tagName) || '';
      const isEditable =
        tag === 'INPUT' ||
        tag === 'TEXTAREA' ||
        tag === 'SELECT' ||
        (evt.target && evt.target.isContentEditable);

      if (isEditable || evt.metaKey || evt.ctrlKey || evt.altKey) return;

      if (evt.key === '1') setViewMode('split');
      else if (evt.key === '2') setViewMode('emitter');
      else if (evt.key === '3') setViewMode('provider');
      else if (evt.key === '4') setViewMode('ledger');
    });

    // En modo 3D Dolly en escritorio, clic sobre el panel en segundo plano hace dolly hacia él
    dom.panelEmitter.addEventListener('click', () => {
      if (state.viewMode === 'provider') {
        setViewMode('emitter');
      }
    });
    dom.panelProvider.addEventListener('click', () => {
      if (state.viewMode === 'emitter') {
        setViewMode('provider');
      }
    });

    // Context bar & selector de tratos
    dom.dealSelector.addEventListener('change', () => {
      state.activeDealId = dom.dealSelector.value;
      state.compressedEvidence = null;
      state.rotatingPass = null;
      state.lastFetchedHmacKey = '';
      lastReleaseQrPayload = '';
      stopHmacRotation();
      stopWebcam();
      renderAll();
      syncUrlQueryParams();
    });

    dom.btnNewDeal.addEventListener('click', () => {
      state.activeDealId = '__new__';
      state.compressedEvidence = null;
      state.rotatingPass = null;
      state.lastFetchedHmacKey = '';
      lastReleaseQrPayload = '';
      stopHmacRotation();
      stopWebcam();
      if (state.viewMode === 'provider' || state.viewMode === 'ledger') {
        setViewMode('split');
      }
      renderAll();
      syncUrlQueryParams();
      dom.contractPrompt.focus();
    });

    dom.btnCopyDealId.addEventListener('click', () => {
      const deal = getActiveDeal();
      if (deal) copyToClipboard(deal.id, 'ID del trato copiado');
    });

    dom.btnOpenHandoff.addEventListener('click', openHandoffModal);
    dom.btnCaptureHandoffModal.addEventListener('click', openHandoffModal);
    dom.btnHandoffShowSplit.addEventListener('click', () => setViewMode('split'));

    // Presets de redacción
    document.querySelectorAll('.preset-chip').forEach((chip) => {
      chip.addEventListener('click', () => {
        dom.contractPrompt.value = chip.dataset.preset || '';
        dom.contractPrompt.focus();
      });
    });

    // Emisor actions
    dom.formCreateDeal.addEventListener('submit', handleCreateDealSubmit);
    dom.btnGenerateCodi.addEventListener('click', handleIssueCodiForDraft);
    dom.btnSimulateCodi.addEventListener('click', handleSimulateCodiWebhook);

    dom.btnCopyChallengeEmitter.addEventListener('click', () => {
      const deal = getActiveDeal();
      if (deal) {
        scrambleText(dom.emitterChallengeCode, deal.challengeCode, 220, true);
        copyToClipboard(deal.challengeCode, `Código reto ${deal.challengeCode} copiado`);
      }
    });

    dom.btnCopyCodiPayload.addEventListener('click', () => {
      const deal = getActiveDeal();
      if (deal) {
        copyToClipboard(deal.qrPayload || deal.peyChargeId || deal.id, 'Payload CoDi copiado');
      }
    });

    dom.btnFocusProvider.addEventListener('click', () => setViewMode('provider'));
    dom.btnViewCertificate.addEventListener('click', openActaModal);

    // Receptor: Handoff & Captura Dual
    dom.btnCopyHandoffWaiting.addEventListener('click', () => {
      const deal = getActiveDeal();
      if (deal) copyToClipboard(buildHandoffUrl(deal.id), 'Enlace Handoff móvil copiado');
    });

    dom.evidenceCameraInput.addEventListener('change', (evt) => {
      const file = evt.target.files && evt.target.files[0];
      handleSelectedImageFile(file);
      evt.target.value = '';
    });

    dom.evidenceFileInput.addEventListener('change', (evt) => {
      const file = evt.target.files && evt.target.files[0];
      handleSelectedImageFile(file);
      evt.target.value = '';
    });

    dom.btnToggleWebcam.addEventListener('click', toggleWebcam);
    dom.btnSnapWebcam.addEventListener('click', snapWebcamFrame);
    dom.btnCloseWebcam.addEventListener('click', stopWebcam);

    dom.btnClearEvidence.addEventListener('click', () => {
      state.compressedEvidence = null;
      renderProviderPanel();
    });

    dom.btnSubmitEvidence.addEventListener('click', handleSubmitEvidence);

    // Pase de Liberación Dual
    dom.btnCopyHmac.addEventListener('click', () => {
      if (state.rotatingPass) {
        scrambleText(dom.releaseHmacShort, truncateHash(state.rotatingPass.token), 220, true);
        copyToClipboard(state.rotatingPass.token, 'Token HMAC-SHA256 completo copiado');
      }
    });

    dom.btnOpenActaProvider.addEventListener('click', openActaModal);
    dom.btnVerifyBurnToken.addEventListener('click', handleVerifyAndBurnHmacToken);
    if (dom.btnScanProviderQr) {
      dom.btnScanProviderQr.addEventListener('click', openQrScannerModal);
    }
    if (dom.btnCloseQrScanner) {
      dom.btnCloseQrScanner.addEventListener('click', closeQrScannerModal);
    }
    if (dom.qrScannerModal) {
      dom.qrScannerModal.addEventListener('click', (evt) => {
        if (evt.target === dom.qrScannerModal) closeQrScannerModal();
      });
    }
    if (dom.btnValidateQrPayload) {
      dom.btnValidateQrPayload.addEventListener('click', handleValidateQrPayload);
    }
    if (dom.providerNipForm) {
      dom.providerNipForm.addEventListener('submit', handleConfirmHandshakeWithNip);
    }
    if (dom.providerNipInput) {
      dom.providerNipInput.addEventListener('input', () => {
        dom.providerNipInput.value = dom.providerNipInput.value.replace(/\D/g, '').slice(0, 6);
      });
    }
    if (dom.btnEmitterNewDeal) {
      dom.btnEmitterNewDeal.addEventListener('click', resetClientForNewDeal);
    }
    if (dom.btnProviderNextDeal) {
      dom.btnProviderNextDeal.addEventListener('click', handleProviderNextDeal);
    }
    if (dom.providerActiveDealSelect) {
      dom.providerActiveDealSelect.addEventListener('change', () => {
        const pickedId = dom.providerActiveDealSelect.value;
        if (!pickedId) return;
        state.activeDealId = pickedId;
        state.compressedEvidence = null;
        state.rotatingPass = null;
        state.lastFetchedHmacKey = '';
        lastReleaseQrPayload = '';
        stopHmacRotation();
        renderAll();
        syncUrlQueryParams();
      });
    }

    // Tira Ledger & Bóveda FLIP
    dom.btnCopyStripHash.addEventListener('click', () => {
      const head = state.ledger[state.ledger.length - 1];
      const hash = head ? head.hash : GENESIS_PREV_HASH;
      scrambleText(dom.stripLatestHash, truncateHash(hash), 220, true);
      copyToClipboard(hash, 'Hash SHA-256 de la punta del Ledger copiado');
    });

    dom.btnExpandLedger.addEventListener('click', () => setViewMode('ledger'));
    dom.btnCloseLedger.addEventListener('click', () =>
      setViewMode(state.lastWorkspaceView || 'split'),
    );
    dom.btnTamperTest.addEventListener('click', handleTamperTest);
    dom.btnRestoreLedger.addEventListener('click', handleRestoreLedger);
    dom.btnRestoreBanner.addEventListener('click', handleRestoreLedger);

    // Modales
    dom.btnCloseActa.addEventListener('click', closeActaModal);
    dom.actaModal.addEventListener('click', (evt) => {
      if (evt.target === dom.actaModal) closeActaModal();
    });

    dom.btnCopyActaHash.addEventListener('click', () => {
      const deal = getActiveDeal();
      if (!deal) return;
      const hash = findDealSettlementHash(deal.id);
      scrambleText(dom.actaLedgerHash, truncateHash(hash), 220, true);
      copyToClipboard(hash, 'Sello SHA-256 del Acta copiado');
    });

    dom.btnPrintActa.addEventListener('click', printActaFoliada);

    dom.btnCopyActaSummary.addEventListener('click', () => {
      const deal = getActiveDeal();
      if (!deal) return;
      const hash = findDealSettlementHash(deal.id);
      const summary = [
        'PACTUM — ACTA FOLIADA DE LIQUIDACIÓN CONDICIONAL',
        `Folio: PACTUM-${deal.id.toUpperCase()}`,
        `Concepto: ${deal.title}`,
        `Monto: ${formatCentsMxn(deal.amountCents)} MXN (${deal.amountCents} centavos)`,
        `Código Reto: ${deal.challengeCode}`,
        `Sello SHA-256: ${hash}`,
      ].join('\n');
      copyToClipboard(summary, 'Resumen del Acta Foliada copiado');
    });

    dom.btnCloseHandoff.addEventListener('click', closeHandoffModal);
    dom.handoffModal.addEventListener('click', (evt) => {
      if (evt.target === dom.handoffModal) closeHandoffModal();
    });

    dom.handoffUrlInput.addEventListener('input', () => {
      const edited = dom.handoffUrlInput.value.trim();
      if (edited) {
        renderQrToCanvas(dom.modalHandoffQr, edited, 196);
      }
    });

    dom.btnCopyHandoffUrl.addEventListener('click', () => {
      copyToClipboard(dom.handoffUrlInput.value.trim(), 'URL Deep-Link copiada');
    });

    dom.btnSwitchToProvider.addEventListener('click', () => {
      closeHandoffModal();
      setViewMode('provider');
    });
  }

  /* ------------------------------------------------------------------------
     16. Arranque, Parseo de Deep-Link y Timers de Precisión
     ------------------------------------------------------------------------ */
  function applyInitialDeepLink() {
    const params = new URLSearchParams(window.location.search);
    const dealParam = params.get('deal');
    const viewParam = (params.get('view') || '').toLowerCase();

    if (dealParam) {
      state.handoffDealParam = dealParam;
      state.activeDealId = dealParam;
    }

    const viewAliasMap = {
      split: 'split',
      '1': 'split',
      emitter: 'emitter',
      emisor: 'emitter',
      '2': 'emitter',
      provider: 'provider',
      receptor: 'provider',
      proveedor: 'provider',
      '3': 'provider',
      ledger: 'ledger',
      vault: 'ledger',
      '4': 'ledger',
    };

    if (dealParam && (viewParam === 'provider' || viewParam === 'receptor' || !viewParam)) {
      state.isHandoffDeepLink = viewParam === 'provider' || viewParam === 'receptor';
    }

    const resolvedView = viewAliasMap[viewParam] || (state.isHandoffDeepLink ? 'provider' : 'split');
    setViewMode(resolvedView, { force: true, silentMotion: true });
  }

  async function bootstrap() {
    bindEvents();
    applyInitialDeepLink();
    renderAll();

    // Asegurar medición exacta del dial tras carga de fuentes
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => updateMagneticDial());
    }
    window.requestAnimationFrame(() => updateMagneticDial());

    connectSseStream();

    const ok = await syncFullStateFromServer();
    if (!ok) {
      await hydrateOfflineFallbackIfNeeded();
    } else if (state.handoffDealParam) {
      // Si el deep-link apunta a un trato específico, asegurar su selección
      const matched = state.deals.find((d) => d.id === state.handoffDealParam);
      if (matched) {
        state.activeDealId = matched.id;
        renderAll();
      } else {
        try {
          const single = await apiFetchCandidates([
            `/api/deals/${encodeURIComponent(state.handoffDealParam)}`,
          ]);
          await ingestServerPayload(single);
        } catch {
          // ignore
        }
      }
    }

    // Reloj TTL ligero (250ms tabular-nums); la rotación HMAC tiene su propio intervalo cancelable
    window.setInterval(() => {
      updateTtlCountdowns();
    }, 250);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrap);
  } else {
    bootstrap();
  }
})();
