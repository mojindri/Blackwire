export type PageKey = "dashboard" | "users" | "inbounds" | "outbounds" | "sections" | "service" | "settings";

export type { CoreSettings } from "../generated/CoreSettings";
import type { CoreSettings } from "../generated/CoreSettings";

export interface Settings {
  firewallAutoOpen: boolean;
  publicBaseUrl: string;
  subscriptionHost: string;
  enforcementIntervalSeconds: number;
  adaptiveRoutingEnabled: boolean;
  adaptiveTuningMode: "off" | "recommend" | "auto" | string;
  adaptiveTuningIntervalSeconds: number;
  adaptiveTuningCooldownSeconds: number;
  adaptiveTuningMaxHysteria2Mbps: number;
  adaptiveTuningState: Record<string, unknown>;
}

export interface Status {
  setupRequired: boolean;
  databaseConnected: boolean;
  schemaVersion: number;
  desiredRevision: number;
  activeRevision: number | null;
  activationState: "active" | "activating" | "failed";
  lastActivationError: string | null;
  runtimeReachable: boolean;
  lastReconciliation: string;
  inbounds: number;
  outbounds: number;
  users: number;
  activeUsers: number;
}

export interface RealityClientValues {
  source: string;
  tag: string | null;
  address: string | null;
  port: number | null;
  uuid: string | null;
  privateKey: string | null;
  publicKey: string;
  shortId: string;
  serverName: string;
  dest: string | null;
}

export interface RealityGeneratedValues {
  privateKey: string;
  publicKey: string;
  shortId: string;
}

export interface TlsServerValues {
  source: string;
  tag: string | null;
  port: number | null;
  serverName: string | null;
  alpn: string[];
  certificateFile: string | null;
  keyFile: string | null;
  allowInsecure: boolean;
}

export interface TlsSelfSignedInput {
  serverName: string;
  days: number;
}

export interface TlsSelfSignedResult {
  serverName: string;
  certificateFile: string;
  keyFile: string;
  days: number;
}

export interface Inbound {
  id: number;
  tag: string;
  listen: string;
  port: number;
  protocol: string;
  enabled: boolean;
  transport?: string;
  security?: string;
  settings: string;
  streamSettings: string;
  sniffing: string;
  limits: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface InboundInput {
  tag: string;
  listen: string;
  port: number;
  protocol: string;
  enabled: boolean;
  transport?: string;
  security?: string;
  settings?: string;
  streamSettings?: string;
  sniffing?: string;
  limits?: string;
}

export interface Outbound {
  id: number;
  tag: string;
  protocol: string;
  enabled: boolean;
  address?: string | null;
  port?: number | null;
  transport?: string;
  security?: string;
  settings: string;
  streamSettings: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface OutboundInput {
  tag: string;
  protocol: string;
  enabled: boolean;
  address?: string | null;
  port?: number | null;
  transport?: string;
  security?: string;
  settings?: string;
  streamSettings?: string;
}

export interface ManagedUser {
  id: number;
  inboundId: number;
  email: string;
  uuid: string;
  flow: string;
  credentialKind?: string;
  credential: Record<string, unknown>;
  method?: string | null;
  note: string;
  enabled: boolean;
  trafficLimitBytes: number | null;
  expiryAt: string | null;
  subscriptionToken?: string;
  subToken: string;
  uploadBytes: number;
  downloadBytes: number;
  enforcementStatus: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface UserInput {
  inboundId: number;
  email: string;
  uuid: string;
  flow?: string;
  credentialKind?: string;
  credential?: Record<string, unknown>;
  password?: string;
  method?: string;
  auth?: string;
  subscriptionToken?: string;
  note?: string;
  enabled: boolean;
  trafficLimitBytes?: number | null;
  expiryAt?: string | null;
}

export interface LoginResponse {
  token: string;
  username: string;
}

export interface ApplyResult {
  revision: number;
  parentRevision: number;
  activeRevision: number | null;
  state: "active" | "activating" | "failed";
  activationClass: "hotSwap" | "listenerHandover";
  message: string;
}

export interface TrafficSnapshot {
  users: Array<{ email: string; uploadBytes: number; downloadBytes: number }>;
  inbounds: Array<{ tag: string; uploadBytes: number; downloadBytes: number }>;
}

export interface RouteInput {
  ruleType: string;
  port: string | null;
  outboundTag: string;
  domains: string[];
  ips: string[];
  inboundTags: string[];
  protocols: string[];
  users: string[];
}

export interface DnsFallbackPolicy {
  invalidUpstreams: boolean;
  routingErrors: boolean;
  routingTimeouts: boolean;
  prefetchTimeouts: boolean;
}

export interface DnsQueryPolicy {
  upstreamSelection: "adaptive" | "ordered";
  clientSubnet: "disabled";
}

export interface RoutingDns {
  domainStrategy: string;
  geoipFile: string | null;
  geositeFile: string | null;
  dnsServers: string[];
  dnsFallback: DnsFallbackPolicy;
  dnsQuery: DnsQueryPolicy;
  rules: RouteInput[];
  balancers: BalancerInput[];
}

export interface BalancerInput {
  tag: string;
  strategy: string;
  members: Array<{ outboundTag: string; profileName: string | null }>;
  adaptive: null | { failureThreshold: number; cooldownSecs: number; ewmaAlpha: number; switchMargin: number };
  healthCheck: null | { url: string; intervalSecs: number; timeoutSecs: number; maxFailures: number };
}

interface CapabilityItem {
  key: string;
  label: string;
  status: "supported" | "experimental" | "deprecated" | "unsupported";
  notes: string;
}

export interface CapabilityMap {
  protocols: CapabilityItem[];
  transports: CapabilityItem[];
  security: CapabilityItem[];
  config: CapabilityItem[];
  runtime: CapabilityItem[];
}

export interface ServiceStatus {
  systemdAvailable: boolean;
  activeState: string;
  subState: string;
  logs: string[];
}

export interface RevisionSummary {
  revision: number;
  parentRevision: number | null;
  actor: string;
  summary: string;
  activationClass: "hotSwap" | "listenerHandover";
  createdAt: string;
}

export interface AppData {
  status: Status | null;
  settings: Settings | null;
  inbounds: Inbound[];
  outbounds: Outbound[];
  users: ManagedUser[];
  traffic: TrafficSnapshot;
  capabilities: CapabilityMap | null;
  service: ServiceStatus | null;
  revisions: RevisionSummary[];
  routingDns: RoutingDns;
  coreSettings: CoreSettings | null;
}
