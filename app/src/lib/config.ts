/** Synapse Security Shield UI 설정 상수 */
export const SHIELD_UI_CONFIG = {
  APP_TITLE: "Synapse Security Shield",
  APP_VERSION: "v0.4.0",
  ALL_DRIVES_TOKEN: "ALL_DRIVES",
  KERNEL_EVENT_CHANNEL: "shield://kernel-event",
  DEFAULT_WORKSPACE: "ALL_DRIVES",
  DEMO_LAB_PATH: "D:\\synapse\\security\\demo-attack-lab",
  DEFAULT_AUTO_QUARANTINE: true,
  DEFAULT_WATCH_INTERVAL_SEC: 10,
  CHART_WIDTH: 640,
  CHART_HEIGHT: 150,
  CHART_PADDING: 18,
  PROTECTED_HARDLOCK_RULES: [
    "SEC001 (하드코딩 시크릿/PEM)",
    "SEC002 (SQL Injection)",
    "SEC003 (임의 코드 실행)",
    "BIN-SIGN-002 (PE Authenticode 손상)",
    "TS-RANSOM-001 (랜섬웨어 급증)",
    "SIG-TAMPER-001 (머클 루트 위변조)",
  ],
} as const;
