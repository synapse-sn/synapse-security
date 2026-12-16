<script lang="ts">
  import { onMount } from "svelte";
  import { SHIELD_UI_CONFIG } from "./lib/config";
  import {
    cryptoKeygen,
    cryptoSign,
    cryptoVerify,
    fetchOverview,
    getKernelWatchStatus,
    listQuarantine,
    listSystemDrives,
    listenKernelEvents,
    quarantineThreat,
    restoreQuarantine,
    runImmuneCalibration,
    runShieldPulse,
    startKernelWatch,
    stopKernelWatch,
    type CryptoActionDto,
    type FindingDto,
    type ImmuneDto,
    type OverviewDto,
    type QuarantineDto,
    type ShieldPulseDto,
  } from "./lib/shieldApi";

  type TabId = "threats" | "immune" | "quarantine" | "crypto";

  let workspacePath = $state<string>(SHIELD_UI_CONFIG.DEFAULT_WORKSPACE);
  let availableDrives = $state<string[]>([]);
  let autoQuarantine = $state<boolean>(SHIELD_UI_CONFIG.DEFAULT_AUTO_QUARANTINE);
  let activeTab = $state<TabId>("threats");
  let watching = $state<boolean>(false);
  let kernelEventCount = $state<number>(0);
  let busy = $state<boolean>(false);
  let statusMessage = $state<string>("전체 드라이브 또는 보호 경로를 선택하고 감시를 시작하세요.");
  let errorMessage = $state<string | null>(null);

  let latestPulse = $state<ShieldPulseDto | null>(null);
  let overview = $state<OverviewDto | null>(null);
  let immune = $state<ImmuneDto | null>(null);
  let quarantineItems = $state<QuarantineDto[]>([]);
  let cryptoResult = $state<CryptoActionDto | null>(null);

  let posture = $derived(latestPulse?.posture ?? overview?.posture ?? "CALM");
  let watchIntervalSec = $derived(
    latestPulse?.recommended_interval_sec ??
      overview?.recommended_interval_sec ??
      SHIELD_UI_CONFIG.DEFAULT_WATCH_INTERVAL_SEC,
  );

  let postureBadgeClass = $derived(
    posture === "LOCKDOWN"
      ? "bg-rose-500/20 text-rose-300 border-rose-500/50"
      : posture === "ELEVATED"
        ? "bg-amber-500/20 text-amber-300 border-amber-500/50"
        : "bg-emerald-500/20 text-emerald-300 border-emerald-500/50",
  );

  let threatLinePath = $derived.by(() => {
    const pts = overview?.points ?? [];
    if (pts.length === 0) return "";
    const w = SHIELD_UI_CONFIG.CHART_WIDTH - SHIELD_UI_CONFIG.CHART_PADDING * 2;
    const h = SHIELD_UI_CONFIG.CHART_HEIGHT - SHIELD_UI_CONFIG.CHART_PADDING * 2;
    const maxVal = Math.max(1, ...pts.map((p) => p.errors * 2 + p.warnings));
    return pts
      .map((p, i) => {
        const x =
          SHIELD_UI_CONFIG.CHART_PADDING +
          (pts.length === 1 ? w / 2 : (i / (pts.length - 1)) * w);
        const y =
          SHIELD_UI_CONFIG.CHART_PADDING + h - ((p.errors * 2 + p.warnings) / maxVal) * h;
        return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  });

  let entropyLinePath = $derived.by(() => {
    const pts = overview?.points ?? [];
    if (pts.length === 0) return "";
    const w = SHIELD_UI_CONFIG.CHART_WIDTH - SHIELD_UI_CONFIG.CHART_PADDING * 2;
    const h = SHIELD_UI_CONFIG.CHART_HEIGHT - SHIELD_UI_CONFIG.CHART_PADDING * 2;
    const maxVal = Math.max(1, ...pts.map((p) => p.changed_files + p.high_entropy_files * 3));
    return pts
      .map((p, i) => {
        const x =
          SHIELD_UI_CONFIG.CHART_PADDING +
          (pts.length === 1 ? w / 2 : (i / (pts.length - 1)) * w);
        const y =
          SHIELD_UI_CONFIG.CHART_PADDING +
          h -
          ((p.changed_files + p.high_entropy_files * 3) / maxVal) * h;
        return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  });

  onMount(() => {
    let unlisten: (() => void) | null = null;
    void (async () => {
      try {
        availableDrives = await listSystemDrives();
        const st = await getKernelWatchStatus();
        watching = st.active;
        unlisten = await listenKernelEvents((ev) => {
          kernelEventCount += 1;
          latestPulse = ev;
          const autoQMsg =
            ev.auto_quarantined.length > 0
              ? ` · 즉시 자동 격리 ${ev.auto_quarantined.length}건`
              : "";
          statusMessage = `[커널 이벤트 #${kernelEventCount}] 변경 ${ev.changed_files}파일 실시간 분석 완료 (${ev.duration_ms}ms · 오류 ${ev.error_count} · 고엔트로피 ${ev.high_entropy_files}${autoQMsg})`;
          void refreshAll();
        });
        await refreshAll();
      } catch (err) {
        errorMessage = `시스템 초기화 실패: ${String(err)}`;
      }
    })();
    return () => {
      if (unlisten) unlisten();
    };
  });

  async function toggleKernelWatch() {
    errorMessage = null;
    try {
      if (watching) {
        await stopKernelWatch();
        watching = false;
        statusMessage = "커널 실시간 감시가 중지되었습니다.";
      } else {
        const st = await startKernelWatch(workspacePath, autoQuarantine);
        watching = st.active;
        statusMessage = `Win32 커널 실시간 감시 가동 중 (유휴 CPU 0% · 대상: ${st.monitored_targets.join(", ")} · 자동 격리 ${st.auto_quarantine ? "ON" : "OFF"})`;
      }
    } catch (err) {
      errorMessage = `커널 실시간 감시 전환 실패: ${String(err)}`;
    }
  }

  async function selectTarget(target: string) {
    workspacePath = target;
    latestPulse = null;
    if (watching) {
      try {
        const st = await startKernelWatch(workspacePath, autoQuarantine);
        statusMessage = `커널 감시 대상 전환 완료: ${st.monitored_targets.join(", ")}`;
      } catch (err) {
        errorMessage = `커널 감시 대상 전환 실패: ${String(err)}`;
      }
    }
    await refreshAll();
  }

  async function toggleAutoQuarantine() {
    autoQuarantine = !autoQuarantine;
    if (watching) {
      try {
        await startKernelWatch(workspacePath, autoQuarantine);
        statusMessage = `커널 실시간 감시 정책 갱신: 자동 격리 ${autoQuarantine ? "ON" : "OFF"}`;
      } catch (err) {
        errorMessage = `자동 격리 정책 갱신 실패: ${String(err)}`;
      }
    }
  }

  async function refreshAll() {
    try {
      errorMessage = null;
      const [ov, imm, q] = await Promise.all([
        fetchOverview(workspacePath),
        runImmuneCalibration(workspacePath, false),
        listQuarantine(workspacePath),
      ]);
      overview = ov;
      immune = imm;
      quarantineItems = q;
    } catch (err) {
      errorMessage = `상태 조회 중 오류가 발생했습니다: ${String(err)}`;
    }
  }

  async function triggerPulse() {
    if (busy) return;
    busy = true;
    errorMessage = null;
    try {
      const pulse = await runShieldPulse(workspacePath, autoQuarantine);
      latestPulse = pulse;
      const autoQMsg =
        pulse.auto_quarantined.length > 0
          ? ` · 자동 격리 ${pulse.auto_quarantined.length}건`
          : "";
      statusMessage = `감시 완료 [${pulse.monitored_targets.join(", ")}] — 전체 ${pulse.total_files.toLocaleString()}파일 중 ${pulse.scanned_files.toLocaleString()}파일 정밀 검사 (${pulse.duration_ms}ms · 변경 ${pulse.changed_files} · 고엔트로피 ${pulse.high_entropy_files}${autoQMsg})`;
      await refreshAll();
    } catch (err) {
      errorMessage = `실시간 보안 감시 실행 실패: ${String(err)}`;
    } finally {
      busy = false;
    }
  }

  async function applyImmune() {
    errorMessage = null;
    try {
      immune = await runImmuneCalibration(workspacePath, true);
      statusMessage = immune.saved_path
        ? `자기 개선 면역 정책 저장 완료: ${immune.saved_path}`
        : "적용할 WARN 오탐 보정 항목이 없습니다 (치명 규칙 영구 보호).";
    } catch (err) {
      errorMessage = `면역 보정 적용 실패: ${String(err)}`;
    }
  }

  async function handleQuarantine(f: FindingDto) {
    errorMessage = null;
    try {
      const entry = await quarantineThreat(workspacePath, f.file, `${f.rule_id}: ${f.message}`);
      statusMessage = `위협 파일 수동 격리 완료 (ID: ${entry.id})`;
      await refreshAll();
      if (latestPulse) {
        latestPulse = {
          ...latestPulse,
          findings: latestPulse.findings.filter((item) => item.file !== f.file),
        };
      }
    } catch (err) {
      errorMessage = `파일 격리 실패: ${String(err)}`;
    }
  }

  async function handleRestore(id: string) {
    errorMessage = null;
    try {
      const restored = await restoreQuarantine(workspacePath, id);
      statusMessage = `SHA-256 무결성 검증 후 복구 완료: ${restored.original_path}`;
      await refreshAll();
    } catch (err) {
      errorMessage = `격리 파일 복구 실패: ${String(err)}`;
    }
  }

  async function handleCrypto(action: "keygen" | "sign" | "verify") {
    errorMessage = null;
    try {
      if (action === "keygen") cryptoResult = await cryptoKeygen(workspacePath);
      else if (action === "sign") cryptoResult = await cryptoSign(workspacePath);
      else cryptoResult = await cryptoVerify(workspacePath);
      statusMessage = cryptoResult.message;
    } catch (err) {
      errorMessage = `암호화 서명 작업 실패: ${String(err)}`;
    }
  }

  // 커널 이벤트 구동(Zero-Polling)으로 전환되어 setInterval 폴링이 불필요함
</script>

<div class="min-h-screen bg-slate-950 text-slate-100 p-6 max-w-6xl mx-auto space-y-6">
  <!-- [구역 1] 상태 인지 & 드라이브 선택 + 자동 격리 제어 헤더 -->
  <header class="space-y-3 pb-2">
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div class="space-y-1">
        <div class="flex items-center gap-3">
          <h1 class="text-xl font-bold tracking-tight text-white">
            {SHIELD_UI_CONFIG.APP_TITLE}
          </h1>
          <span class="text-xs px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-400">
            {SHIELD_UI_CONFIG.APP_VERSION} · Zero-Dep Rust
          </span>
          <span class={`inline-flex items-center gap-1.5 text-xs font-semibold px-2.5 py-0.5 rounded-full border ${postureBadgeClass}`}>
            <span class="w-1.5 h-1.5 rounded-full bg-current"></span>
            {posture} · {watchIntervalSec}s 주기
          </span>
        </div>
        <p class="text-xs text-slate-400">{statusMessage}</p>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <button
          onclick={toggleAutoQuarantine}
          class={`px-3 py-1.5 rounded-lg text-xs font-semibold border ${
            autoQuarantine
              ? "bg-rose-950/70 border-rose-500/70 text-rose-200"
              : "bg-slate-900 border-slate-800 text-slate-400 hover:border-slate-600"
          }`}
          title="치명 위협 및 랜섬웨어 고엔트로피 파일 탐지 시 즉시 XOR 봉인 격리 (OS 시스템 경로 영구 보호)"
        >
          {autoQuarantine ? "자동 격리 ON" : "자동 격리 OFF"}
        </button>
        <button
          onclick={triggerPulse}
          disabled={busy}
          class="px-4 py-1.5 rounded-lg text-sm font-semibold bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white"
        >
          {busy ? "드라이브 스캔 중..." : "전체 정밀 스캔"}
        </button>
        <button
          onclick={toggleKernelWatch}
          class={`px-3.5 py-1.5 rounded-lg text-sm font-medium border ${
            watching
              ? "bg-emerald-950/60 border-emerald-500 text-emerald-300"
              : "bg-slate-900 border-slate-800 text-slate-300 hover:border-slate-600"
          }`}
          title="Win32 ReadDirectoryChangesW OS 커널 이벤트 감시 (평소 CPU 0%, 파일 변경 시 밀리초 단위 즉시 탐지)"
        >
          {watching ? `커널 감시 ON (0% CPU · #${kernelEventCount})` : "커널 실시간 감시 OFF"}
        </button>
      </div>
    </div>

    <!-- 드라이브 & 감시 범위 원클릭 선택 바 -->
    <div class="flex flex-wrap items-center gap-2 bg-slate-900/70 border border-slate-800 rounded-xl p-2.5">
      <span class="text-xs font-semibold text-slate-400 px-1.5">감시 대상</span>
      <button
        onclick={() => selectTarget(SHIELD_UI_CONFIG.ALL_DRIVES_TOKEN)}
        class={`px-2.5 py-1 rounded-md text-xs font-semibold border ${
          workspacePath === SHIELD_UI_CONFIG.ALL_DRIVES_TOKEN
            ? "bg-cyan-600/20 border-cyan-500 text-cyan-200"
            : "bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-600"
        }`}
      >
        전체 드라이브 ({availableDrives.length})
      </button>
      {#each availableDrives as drv}
        <button
          onclick={() => selectTarget(drv)}
          class={`px-2.5 py-1 rounded-md text-xs font-mono border ${
            workspacePath === drv
              ? "bg-cyan-600/20 border-cyan-500 text-cyan-200"
              : "bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-600"
          }`}
        >
          {drv}
        </button>
      {/each}
      <button
        onclick={() => selectTarget(SHIELD_UI_CONFIG.DEMO_LAB_PATH)}
        class={`px-2.5 py-1 rounded-md text-xs font-medium border ${
          workspacePath === SHIELD_UI_CONFIG.DEMO_LAB_PATH
            ? "bg-amber-600/20 border-amber-500 text-amber-200"
            : "bg-slate-950 border-slate-800 text-amber-300/80 hover:border-amber-600"
        }`}
      >
        공격 테스트 랩
      </button>
      <input
        type="text"
        bind:value={workspacePath}
        placeholder="ALL_DRIVES 또는 경로 직접 입력 (예: D:\)"
        class="ml-auto bg-slate-950 border border-slate-800 rounded-lg px-3 py-1 text-xs w-64 text-slate-100 focus:outline-none focus:border-cyan-500"
      />
    </div>
  </header>

  {#if errorMessage}
    <div class="p-3 rounded-lg border border-rose-500/40 bg-rose-950/40 text-rose-200 text-sm">
      {errorMessage}
    </div>
  {/if}

  {#if (latestPulse?.auto_quarantined.length ?? 0) > 0}
    <div class="p-3.5 rounded-lg border border-emerald-500/70 bg-emerald-950/50 text-emerald-100 text-sm flex flex-wrap items-center justify-between gap-2">
      <div>
        <span class="font-bold">[자동 격리 방어 작동]</span>
        치명 위협 파일 <strong>{latestPulse?.auto_quarantined.length}건</strong>을 즉시 XOR 무력화 금고로 격리했습니다.
        <span class="text-xs text-emerald-300/80 ml-1">(금고: {latestPulse?.vault_path})</span>
      </div>
      <button
        onclick={() => (activeTab = "quarantine")}
        class="px-3 py-1 rounded bg-emerald-600/30 border border-emerald-500/60 text-xs font-semibold hover:bg-emerald-600/50"
      >
        격리소 확인 · 복구
      </button>
    </div>
  {/if}

  {#if overview?.ransomware_spike || latestPulse?.ransomware_spike}
    <div class="p-3.5 rounded-lg border border-rose-500 bg-rose-950/70 text-rose-100 text-sm font-semibold">
      [LOCKDOWN 경보] 시계열 Z-Score 랜섬웨어 의심 급증 감지 — 대량 파일 변경 및 고엔트로피 파일이 확인되었습니다!
    </div>
  {/if}

  <!-- [구역 2] 공통 영역(Common Region): 시계열 KPI 4열 + 연속성 추이 차트 -->
  <section class="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
    <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 text-sm">
      <div class="bg-slate-950 rounded-lg p-3 border border-slate-800">
        <div class="text-xs text-slate-400">누적 감시 / 0-Read 스캔</div>
        <div class="text-lg font-bold text-white mt-0.5">
          {overview?.total_runs ?? 0}회
          <span class="text-xs font-normal text-slate-400 ml-1">
            ({latestPulse?.scanned_files ?? 0}/{latestPulse?.total_files ?? 0})
          </span>
        </div>
      </div>
      <div class="bg-slate-950 rounded-lg p-3 border border-slate-800">
        <div class="text-xs text-slate-400">탐지 오류 / 경고</div>
        <div class="text-lg font-bold text-rose-400 mt-0.5">
          {latestPulse?.error_count ?? 0}
          <span class="text-amber-400 text-sm">/ {latestPulse?.warning_count ?? 0}</span>
        </div>
      </div>
      <div class="bg-slate-950 rounded-lg p-3 border border-slate-800">
        <div class="text-xs text-slate-400">위협 Z-Score</div>
        <div class="text-lg font-bold text-cyan-300 mt-0.5">
          {(overview?.threat_zscore ?? 0).toFixed(2)}σ
        </div>
      </div>
      <div class="bg-slate-950 rounded-lg p-3 border border-slate-800">
        <div class="text-xs text-slate-400">격리소 보관 / 엔트로피 Z</div>
        <div class="text-lg font-bold text-amber-300 mt-0.5">
          {quarantineItems.length}건
          <span class="text-xs text-slate-400 ml-1">({(overview?.change_zscore ?? 0).toFixed(2)}σ)</span>
        </div>
      </div>
    </div>

    <div class="space-y-2">
      <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
        <h2 class="font-semibold text-slate-300">시계열 위협 & 파일변조/고엔트로피 추이 (최근 30회)</h2>
        <div class="flex items-center gap-3 text-slate-400">
          <span class="text-rose-400">● 위협 지수</span>
          <span class="text-cyan-400">● 변경·고엔트로피</span>
          <span>| {overview?.summary_note ?? "감시 실행 후 시계열 추세가 표시됩니다."}</span>
        </div>
      </div>
      <svg
        viewBox={`0 0 ${SHIELD_UI_CONFIG.CHART_WIDTH} ${SHIELD_UI_CONFIG.CHART_HEIGHT}`}
        class="w-full h-36 bg-slate-950 rounded-lg border border-slate-800"
      >
        {#if threatLinePath}
          <path d={threatLinePath} fill="none" stroke="#fb7185" stroke-width="2.2" />
        {/if}
        {#if entropyLinePath}
          <path d={entropyLinePath} fill="none" stroke="#22d3ee" stroke-width="2.2" />
        {/if}
        {#if (overview?.points.length ?? 0) === 0}
          <text x="50%" y="50%" text-anchor="middle" fill="#64748b" font-size="13">
            [정밀 감시 실행]을 클릭하면 드라이브 시계열 그래프가 실시간 누적됩니다.
          </text>
        {/if}
      </svg>
    </div>
  </section>

  <!-- [구역 3] 공통 영역(Common Region): 세그먼트 탭 + 대응 워크스페이스 -->
  <section class="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
  <nav class="flex gap-1.5 p-1 rounded-lg bg-slate-950 border border-slate-800">
    {#each [
      ["threats", "실시간 위협 & EMA 핫스팟"],
      ["immune", "자기 개선 면역 엔진"],
      ["quarantine", `안전 격리소 (${quarantineItems.length})`],
      ["crypto", "Ed25519 무결성 서명"],
    ] as [id, label]}
      <button
        onclick={() => (activeTab = id as TabId)}
        class={`px-3.5 py-1.5 rounded-md text-xs font-semibold ${
          activeTab === id
            ? "bg-slate-800 text-cyan-300 border border-slate-700"
            : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60"
        }`}
      >
        {label}
      </button>
    {/each}
  </nav>

  <!-- 탭 1: 위협 & 핫스팟 -->
  {#if activeTab === "threats"}
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <div class="lg:col-span-2 bg-slate-900/70 border border-slate-800 rounded-lg p-4 space-y-2">
        <h3 class="text-sm font-semibold text-slate-200">
          잔존 보안 위협 {autoQuarantine ? "(치명 위협은 자동 격리됨)" : "(수동 격리 모드)"}
        </h3>
        {#if (latestPulse?.findings.length ?? 0) === 0}
          <p class="text-xs text-emerald-400 py-4">
            현재 잔존 위협이 없습니다. (자동 격리된 파일은 [안전 격리소] 탭에서 확인할 수 있습니다.)
          </p>
        {:else}
          <div class="space-y-2 max-h-72 overflow-y-auto">
            {#each latestPulse?.findings ?? [] as f}
              <div class="flex items-start justify-between gap-3 p-2.5 rounded bg-slate-950 border border-slate-800 text-xs">
                <div>
                  <span class="font-bold text-rose-400">[{f.rule_id}]</span>
                  <span class="text-slate-300 ml-1 break-all">{f.file}:{f.line}</span>
                  <p class="text-slate-400 mt-0.5">{f.message}</p>
                </div>
                <button
                  onclick={() => handleQuarantine(f)}
                  class="shrink-0 px-2.5 py-1 rounded bg-rose-600/20 border border-rose-500/40 text-rose-300 hover:bg-rose-600/40"
                >
                  격리
                </button>
              </div>
            {/each}
          </div>
        {/if}
      </div>

      <div class="bg-slate-900/70 border border-slate-800 rounded-lg p-4 space-y-2">
        <h3 class="text-sm font-semibold text-slate-200">시계열 EMA 위험 핫스팟 TOP-10</h3>
        {#if (overview?.hotspots.length ?? 0) === 0}
          <p class="text-xs text-slate-400 py-4">누적된 위험 핫스팟이 없습니다.</p>
        {:else}
          <div class="space-y-2">
            {#each overview?.hotspots ?? [] as h}
              <div class="text-xs">
                <div class="flex justify-between text-slate-300">
                  <span class="truncate max-w-[180px]" title={h.rel_path}>{h.rel_path}</span>
                  <span class="text-amber-300">{h.ema_risk.toFixed(2)} ({h.hit_runs}회)</span>
                </div>
                <div class="h-1.5 bg-slate-800 rounded mt-1 overflow-hidden">
                  <div
                    class="h-full bg-amber-500"
                    style={`width: ${Math.min(100, h.ema_risk * 100)}%`}
                  ></div>
                </div>
              </div>
            {/each}
          </div>
        {/if}
      </div>
    </div>
  {/if}

  <!-- 탭 2: 자기 개선 면역 엔진 -->
  {#if activeTab === "immune"}
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div class="bg-slate-900/70 border border-slate-800 rounded-lg p-4 space-y-3">
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-semibold text-slate-200">자가 학습 오탐 보정 (WARN 한정)</h3>
          <button
            onclick={applyImmune}
            class="px-3 py-1 rounded text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white"
          >
            면역 보정 적용
          </button>
        </div>
        {#if (immune?.suggested_mute_rules.length ?? 0) === 0}
          <p class="text-xs text-slate-400">자동 완화 제안 대상 WARN 규칙이 없습니다.</p>
        {:else}
          <ul class="space-y-1 text-xs text-slate-300">
            {#each immune?.suggested_mute_rules ?? [] as [rule, cnt]}
              <li class="p-2 rounded bg-slate-950 border border-slate-800">
                {rule} — 반복 승인 {cnt}회 (자동 완화 가능)
              </li>
            {/each}
          </ul>
        {/if}
      </div>

      <div class="bg-slate-900/70 border border-slate-800 rounded-lg p-4 space-y-2">
        <h3 class="text-sm font-semibold text-emerald-300">영구 하드락(Hard-Lock) & OS 시스템 경로 보호</h3>
        <p class="text-xs text-slate-400">
          치명 규칙은 자동 완화되지 않으며, Windows/Program Files 등 OS 핵심 경로는 절대 자동 격리되지 않습니다.
        </p>
        <ul class="space-y-1 text-xs text-slate-300">
          {#each SHIELD_UI_CONFIG.PROTECTED_HARDLOCK_RULES as rule}
            <li class="p-2 rounded bg-slate-950 border border-emerald-900/50">🔒 {rule}</li>
          {/each}
        </ul>
      </div>
    </div>
  {/if}

  <!-- 탭 3: 안전 격리소 -->
  {#if activeTab === "quarantine"}
    <div class="bg-slate-900/70 border border-slate-800 rounded-lg p-4 space-y-2">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h3 class="text-sm font-semibold text-slate-200">XOR 무력화 안전 격리소 (.sqrn)</h3>
        {#if overview?.vault_path}
          <span class="text-xs font-mono text-slate-400">금고: {overview.vault_path}</span>
        {/if}
      </div>
      {#if quarantineItems.length === 0}
        <p class="text-xs text-slate-400 py-4">격리된 파일이 없습니다.</p>
      {:else}
        <div class="space-y-2 max-h-80 overflow-y-auto">
          {#each quarantineItems as item}
            <div class="flex items-center justify-between gap-3 p-2.5 rounded bg-slate-950 border border-slate-800 text-xs">
              <div class="min-w-0">
                <div class="font-semibold text-slate-200 break-all">{item.original_path}</div>
                <div class="text-slate-400">ID: {item.id} · {item.size_bytes} bytes · 사유: {item.reason}</div>
              </div>
              <button
                onclick={() => handleRestore(item.id)}
                class="shrink-0 px-3 py-1 rounded bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-600/40"
              >
                무결성 복구
              </button>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/if}

  <!-- 탭 4: Ed25519 무결성 서명 -->
  {#if activeTab === "crypto"}
    <div class="bg-slate-900/70 border border-slate-800 rounded-lg p-4 space-y-4">
      <h3 class="text-sm font-semibold text-slate-200">RFC 8032 Ed25519 무결성 서명 & 검증</h3>
      <div class="flex flex-wrap gap-2">
        <button
          onclick={() => handleCrypto("keygen")}
          class="px-3.5 py-1.5 rounded text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-600"
        >
          1. Ed25519 키쌍 생성
        </button>
        <button
          onclick={() => handleCrypto("sign")}
          class="px-3.5 py-1.5 rounded text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white"
        >
          2. 대상 머클 루트 서명
        </button>
        <button
          onclick={() => handleCrypto("verify")}
          class="px-3.5 py-1.5 rounded text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white"
        >
          3. 공개키 핀닝 무결성 검증
        </button>
      </div>
      {#if cryptoResult}
        <div
          class={`p-3 rounded border text-xs space-y-1 ${
            cryptoResult.ok
              ? "bg-emerald-950/40 border-emerald-600/50 text-emerald-200"
              : "bg-rose-950/40 border-rose-600/50 text-rose-200"
          }`}
        >
          <div class="font-semibold">{cryptoResult.message}</div>
          {#if cryptoResult.merkle_root}
            <div class="font-mono break-all">머클 루트: {cryptoResult.merkle_root}</div>
          {/if}
          {#if cryptoResult.public_key_hex}
            <div class="font-mono break-all">공개키 HEX: {cryptoResult.public_key_hex}</div>
          {/if}
        </div>
      {/if}
    </div>
  {/if}
  </section>
</div>
