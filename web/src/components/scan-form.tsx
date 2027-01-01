/**
 * The new-scan form (RF-15..RF-19): react-hook-form + a zod schema that mirrors the API's
 * validation, pre-filled from `GET /api/config/defaults`. Active mode reveals the
 * "authorized by" field and a warning. Server-side field errors merge back onto the form.
 * Profile selection integration: profile dropdown using GET /api/config/profiles API,
 * default profile passive_only, profile included in ScanCreate submission body.
 */
"use client";

import React from "react";
import { AlertTriangle } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useForm, type Resolver } from "react-hook-form";

import { DisabledChecksField } from "@/components/disabled-checks-field";
import { FieldSelect } from "@/components/field-select";
import { SubmitButton } from "@/components/submit-button";
import { ProfileCard } from "@/components/profile-card";
import {
  Form,
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { useChecks } from "@/hooks/use-checks";
import { useCreateScan } from "@/hooks/use-scans";
import { useScanDefaults } from "@/hooks/use-defaults";
import { useQuery } from "@tanstack/react-query";
import { api, ApiError, fieldErrors, type ProfileOut, type ScanCreate } from "@/lib/api";
import type { ScanFormInput as FormValues, ScanFormOutput } from "@/lib/scan-resolver";

// The schema (and zod with it) loads on demand: validation only runs on submit, so the
// initial bundle of /scans/new — and the route prefetch from /scans — stay free of it.
const loadResolver = () => import("@/lib/scan-resolver");

const resolver: Resolver<FormValues, unknown, ScanFormOutput> = async (values, context, options) =>
  (await loadResolver()).scanResolver(values, context, options);

const FALLBACK: FormValues = {
  target: "",
  mode: "passive",
  scope: "host",
  max_pages: 50,
  delay_ms: 200,
  follow_robots: true,
  authorized_by: "",
  disabled_checks: [],
  profile: "passive_only",
};

// Minimal profile metadata shells used only when GET /api/config/profiles is unavailable.
// Check counts are intentionally omitted (null) rather than estimated.
const PROFILE_META: Record<
  "passive_only" | "safe_active" | "advanced_authorized",
  {
    name: string;
    description: string;
    authRequired: boolean;
    limits: Record<string, number>;
    enabledKinds: string[];
    allowedChecks: string[];
  }
> = {
  passive_only: {
    name: "Passive Only",
    description: "Run only passive security checks. Safe by default; requires no authorization.",
    authRequired: false,
    limits: {},
    enabledKinds: [],
    allowedChecks: [],
  },
  safe_active: {
    name: "Safe Active",
    description:
      "Run passive checks plus safe active checks. Requires authorized_by for active mode.",
    authRequired: true,
    limits: {},
    enabledKinds: [],
    allowedChecks: [],
  },
  advanced_authorized: {
    name: "Advanced Authorized",
    description:
      "Run passive + active checks with optional stored XSS opt-in. Requires authorized_by.",
    authRequired: true,
    limits: {},
    enabledKinds: [],
    allowedChecks: [],
  },
};

const PROFILE_ORDER: readonly ("passive_only" | "safe_active" | "advanced_authorized")[] = [
  "passive_only",
  "safe_active",
  "advanced_authorized",
];

const STORED_XSS_CHECK_ID = "injection.xss.stored";

export function ScanForm() {
  const defaults = useScanDefaults();
  const checks = useChecks();
  const createScan = useCreateScan();

  // Fetch profiles from GET /api/config/profiles using the shared typed API client.
  const {
    data: profilesData,
    isLoading: profilesLoading,
    isError: profilesError,
  } = useQuery<ProfileOut[]>({
    queryKey: ["config", "profiles"],
    queryFn: api.profiles,
    staleTime: 5 * 60_000,
  });

  const form = useForm<FormValues, unknown, ScanFormOutput>({
    resolver,
    defaultValues: FALLBACK,
  });
  // react-hook-form needs this subscription for reset({ keepDirtyValues: true }) to preserve
  // edits made while the server defaults are still loading.
  const { dirtyFields } = form.formState;

  // Profile state: passive_only is the safe default.
  const [profile, setProfile] = useState<"passive_only" | "safe_active" | "advanced_authorized">(
    "passive_only",
  );
  // Explicit opt-in for stored XSS (unchecked by default; only valid for advanced_authorized + active).
  const [optInStoredXss, setOptInStoredXss] = useState(false);
  // Explicit notice when switching scan mode adjusts profile/opt-in compatibility.
  const [modeSyncNotice, setModeSyncNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!defaults.data) return;
    const configuredMode = defaults.data.mode === "active" ? "active" : "passive";
    const nextMode = dirtyFields.mode ? form.getValues("mode") : configuredMode;
    const nextProfile = dirtyFields.profile
      ? profile
      : nextMode === "active" && profile === "passive_only"
        ? "safe_active"
        : nextMode === "passive"
          ? "passive_only"
          : profile;
    if (nextProfile !== profile) {
      setProfile(nextProfile);
    }
    form.reset(
      {
        ...FALLBACK,
        target: form.getValues("target"),
        mode: nextMode,
        scope: defaults.data.scope === "subdomains" ? "subdomains" : "host",
        max_pages: defaults.data.max_pages,
        delay_ms: defaults.data.delay_ms,
        follow_robots: defaults.data.follow_robots,
        profile: nextProfile,
      },
      { keepDirtyValues: true },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [defaults.data]);

  // react-hook-form's watch() is opaque to the React Compiler lint; it is the
  // library's supported subscription API and there is no compiler-friendly form.
  // eslint-disable-next-line react-hooks/incompatible-library
  const mode = form.watch("mode");

  function handleModeChange(nextModeValue: string) {
    const nextMode = nextModeValue === "active" ? "active" : "passive";
    form.setValue("mode", nextMode, { shouldValidate: false, shouldDirty: true });
    form.clearErrors("profile");
    if (nextMode === "passive") {
      setOptInStoredXss(false);
      if (profile !== "passive_only") {
        setProfile("passive_only");
        form.setValue("profile", "passive_only", { shouldDirty: true });
        setModeSyncNotice(
          "Switched to Passive mode: profile set to Passive Only and stored XSS opt-in cleared.",
        );
      } else {
        setModeSyncNotice(null);
      }
    } else if (profile === "passive_only") {
      setProfile("safe_active");
      form.setValue("profile", "safe_active", { shouldDirty: true });
      setModeSyncNotice(
        "Switched to Active mode: profile updated to Safe Active. Enter who authorized this scan.",
      );
    } else {
      setModeSyncNotice(null);
    }
  }

  // Map authoritative check modes from GET /api/checks for accurate passive/active counts.
  const checkModeById = useMemo(() => {
    const map = new Map<string, string>();
    for (const c of checks.data ?? []) {
      map.set(c.id, c.mode);
    }
    return map;
  }, [checks.data]);

  // Reset stored XSS opt-in whenever the profile or mode no longer allows it.
  useEffect(() => {
    if ((mode !== "active" || profile !== "advanced_authorized") && optInStoredXss) {
      setOptInStoredXss(false);
    }
  }, [mode, profile, optInStoredXss]);

  // Generic error state for server errors that don't map to a specific field
  const [genericError, setGenericError] = useState(false);

  const profilesById = useMemo(() => {
    const map = new Map<string, ProfileOut>();
    for (const p of profilesData ?? []) {
      map.set(p.id, p);
    }
    return map;
  }, [profilesData]);

  // Profile description displayed below the cards
  const selectedProfileApi = profilesById.get(profile);
  const profileDescription = selectedProfileApi?.description ?? PROFILE_META[profile].description;

  const storedXssLimit = selectedProfileApi?.limits?.[STORED_XSS_CHECK_ID];

  // Transform profile options for ProfileCard component
  const profileCards = useMemo(() => {
    return PROFILE_ORDER.map((id) => {
      const apiProfile = profilesById.get(id);
      const fallbackMeta = PROFILE_META[id];
      const name = apiProfile?.name ?? fallbackMeta.name;
      const desc = apiProfile?.description ?? fallbackMeta.description;
      const allowedChecks = apiProfile
        ? apiProfile.allowed_checks.filter((checkId) => checkId !== "injection.cmdi.os")
        : fallbackMeta.allowedChecks;
      const enabledKinds = apiProfile
        ? apiProfile.enabled_kinds.filter((kind) => kind !== "cmdi")
        : fallbackMeta.enabledKinds;
      const limits = apiProfile?.limits ?? fallbackMeta.limits;
      const authRequired = apiProfile
        ? apiProfile.auth_required_on_active
        : fallbackMeta.authRequired;

      const hasAuthoritativeCounts = Boolean(apiProfile) && checkModeById.size > 0;
      const passiveChecksCount = hasAuthoritativeCounts
        ? allowedChecks.filter((checkId) => checkModeById.get(checkId) !== "active").length
        : null;
      const activeChecksCount = hasAuthoritativeCounts
        ? allowedChecks.filter((checkId) => checkModeById.get(checkId) === "active").length
        : null;
      const checkCount = hasAuthoritativeCounts ? allowedChecks.length : null;

      return {
        id,
        name,
        description: desc,
        checkCount,
        activeChecksCount,
        passiveChecksCount,
        authRequired,
        optInStoredXSS: limits?.[STORED_XSS_CHECK_ID] !== undefined || id === "advanced_authorized",
        enabledKinds,
        allowedChecks,
        isSelected: id === profile,
        onSelect: (selectedId: "passive_only" | "safe_active" | "advanced_authorized") => {
          const isAllowedForMode =
            mode === "passive" ? selectedId === "passive_only" : selectedId !== "passive_only";
          if (!isAllowedForMode) return;
          setProfile(selectedId);
          form.setValue("profile", selectedId, { shouldValidate: true, shouldDirty: true });
          form.clearErrors("profile");
        },
        disabled: mode === "active" ? id === "passive_only" : id !== "passive_only",
      };
    });
  }, [profilesById, profile, mode, form, checkModeById]);

  // `values` is the resolver's output: already validated, coerced and defaulted.
  function onSubmit(parsed: ScanFormOutput) {
    setGenericError(false);
    if (parsed.mode === "active" && parsed.profile === "passive_only") {
      form.setError("profile", {
        message:
          "Passive-only profile cannot be used with active mode. Select Safe Active or Advanced Authorized.",
      });
      return;
    }
    const effectiveProfile: "passive_only" | "safe_active" | "advanced_authorized" =
      parsed.mode === "passive" ? "passive_only" : parsed.profile;
    const optInChecks =
      parsed.mode === "active" && effectiveProfile === "advanced_authorized" && optInStoredXss
        ? [STORED_XSS_CHECK_ID]
        : [];
    const body: ScanCreate = {
      target: parsed.target,
      mode: parsed.mode,
      scope: parsed.scope,
      max_pages: parsed.max_pages,
      delay_ms: parsed.delay_ms,
      follow_robots: parsed.follow_robots,
      disabled_checks: parsed.disabled_checks,
      profile: effectiveProfile,
      opt_in_checks: optInChecks,
      ...(parsed.mode === "active" ? { authorized_by: parsed.authorized_by } : {}),
    };
    createScan.mutate(body, {
      onError: (error) => {
        if (error instanceof ApiError) {
          const fieldErrs = fieldErrors(error);
          if (Object.keys(fieldErrs).length === 0) {
            setGenericError(true);
          } else {
            for (const [field, message] of Object.entries(fieldErrs)) {
              form.setError(field as keyof FormValues, { message });
            }
          }
        } else {
          setGenericError(true);
        }
      },
    });
  }

  return (
    <Form {...form}>
      <form
        onSubmit={form.handleSubmit(onSubmit)}
        onFocusCapture={() => void loadResolver()}
        noValidate
        className="max-w-2xl space-y-6"
      >
        <FormField
          control={form.control}
          name="target"
          render={({ field }) => (
            <FormItem>
              <FormLabel>Target</FormLabel>
              <FormControl>
                <Input placeholder="https://example.com" autoComplete="off" {...field} />
              </FormControl>
              <FormMessage />
            </FormItem>
          )}
        />

        <div className="grid gap-4 sm:grid-cols-2">
          <FormField
            control={form.control}
            name="mode"
            render={({ field }) => (
              <FormItem>
                <FormLabel htmlFor="scan-mode">Mode</FormLabel>
                <FieldSelect
                  id="scan-mode"
                  label="Mode"
                  value={field.value}
                  onValueChange={handleModeChange}
                  options={[
                    { value: "passive", label: "Passive (safe, default)" },
                    { value: "active", label: "Active (intrusive)" },
                  ]}
                />
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="scope"
            render={({ field }) => (
              <FormItem>
                <FormLabel htmlFor="scan-scope">Scope</FormLabel>
                <FieldSelect
                  id="scan-scope"
                  label="Scope"
                  value={field.value}
                  onValueChange={field.onChange}
                  options={[
                    { value: "host", label: "This host only" },
                    { value: "subdomains", label: "Host + subdomains" },
                  ]}
                />
                <FormMessage />
              </FormItem>
            )}
          />
        </div>

        {/* Profile selection cards - primary scan configuration method */}
        <FormField
          control={form.control}
          name="profile"
          render={() => (
            <FormItem>
              <FormLabel>Scan Profile</FormLabel>
              {profilesLoading ? (
                <p className="text-muted-foreground text-sm" role="status">
                  Loading scan profiles…
                </p>
              ) : null}
              {profilesError ? (
                <p className="text-muted-foreground text-sm" role="status">
                  Profile catalog unavailable; showing basic profile options without check counts.
                </p>
              ) : null}
              <FormControl>
                <div className="grid gap-4" role="group" aria-label="Scan profile">
                  {profileCards.map((card) => (
                    <ProfileCard key={card.id} {...card} />
                  ))}
                </div>
              </FormControl>
              <FormDescription>
                {mode === "passive"
                  ? "Passive mode only allows Passive Only. Select Active mode to enable Safe Active or Advanced Authorized."
                  : profileDescription}
              </FormDescription>
              {modeSyncNotice ? (
                <p className="text-muted-foreground text-sm" role="status">
                  {modeSyncNotice}
                </p>
              ) : null}
              <FormMessage />
            </FormItem>
          )}
        />

        {mode === "active" && profile === "advanced_authorized" ? (
          <div className="border-severity-high/50 bg-card/90 rounded-md border p-3 text-sm">
            <label className="flex items-start gap-2 font-medium">
              <input
                type="checkbox"
                className="mt-0.5 size-4"
                checked={optInStoredXss}
                onChange={(event) => setOptInStoredXss(event.target.checked)}
              />
              <span>
                Enable stored XSS opt-in (<code>{STORED_XSS_CHECK_ID}</code>)
              </span>
            </label>
            <p className="text-muted-foreground mt-1 pl-6 text-xs">
              Submits benign marker payloads that the target may store permanently
              {storedXssLimit !== undefined ? ` (capped at ${storedXssLimit} hits)` : ""}. Off by
              default. Requires explicit authorization. Command injection (CMDI) remains disabled.
            </p>
          </div>
        ) : null}

        {/* Profile safety requirements disclosure */}
        {profileDescription && (
          <div className="border-severity-high/50 bg-card/90 mt-3 rounded-md border-l-4 p-3 text-sm">
            <strong>Safety requirements:</strong> {profileDescription}
          </div>
        )}

        {mode === "active" ? (
          <>
            <div
              role="alert"
              className="border-severity-high/50 bg-card/90 flex gap-2 rounded-md border p-3 text-sm"
            >
              <AlertTriangle className="text-severity-high mt-0.5 size-4 shrink-0" aria-hidden />
              <div>
                Active scans send potentially intrusive traffic. Only run them against systems you
                are authorized to test. Confirm written scope, permitted techniques, request limits,
                and an emergency contact before starting.
              </div>
            </div>
            <div role="note" className="border-border bg-card/90 rounded-md border p-3 text-sm">
              <strong>Request volume:</strong> Active profiles can send substantially more requests
              than the Max pages value because multiple checks run against each discovered page and
              endpoint. The delay is applied between requests to the same host, so higher delays can
              noticeably increase scan time. In local fixture testing, Safe Active used about 300
              requests even with a one-page limit.
            </div>
            <FormField
              control={form.control}
              name="authorized_by"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Authorized by (required)</FormLabel>
                  <FormControl>
                    <Input placeholder="name / engagement reference" {...field} />
                  </FormControl>
                  <FormDescription>
                    Required for active scans; recorded in every report for this scan.
                  </FormDescription>
                  <FormMessage />
                </FormItem>
              )}
            />
          </>
        ) : null}

        <div className="grid gap-4 sm:grid-cols-2">
          <FormField
            control={form.control}
            name="max_pages"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Max pages</FormLabel>
                <FormControl>
                  <Input type="number" min={1} {...field} value={field.value as number | string} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="delay_ms"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Delay between requests (ms)</FormLabel>
                <FormControl>
                  <Input type="number" min={0} {...field} value={field.value as number | string} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
        </div>

        <FormField
          control={form.control}
          name="follow_robots"
          render={({ field }) => (
            <FormItem>
              <label className="flex items-center gap-2 text-sm font-medium">
                <input
                  type="checkbox"
                  className="size-4"
                  checked={field.value}
                  onChange={(event) => field.onChange(event.target.checked)}
                />
                Follow robots.txt
              </label>
              <p className="text-muted-foreground text-xs">
                When enabled, AWSS applies each in-scope origin’s own robots.txt rules to crawl
                discovery and safe POST candidates. When disabled, those rules are bypassed, but the
                target robots.txt may still be read for sitemap declarations. This is not access
                control.
              </p>
            </FormItem>
          )}
        />

        <FormField
          control={form.control}
          name="disabled_checks"
          render={({ field }) => (
            <FormItem>
              <FormLabel>Checks to disable for this scan</FormLabel>
              <DisabledChecksField value={field.value} onChange={field.onChange} />
            </FormItem>
          )}
        />

        <p className="text-muted-foreground text-sm">
          The configured fail-on level is{" "}
          <span className="font-medium">{defaults.data?.fail_on ?? "medium"}</span>. It sets the
          exit code of the command line, so the dashboard only shows it.
        </p>

        {genericError ? (
          <p className="text-destructive text-sm" role="alert">
            Could not start the scan. Check the fields and try again.
          </p>
        ) : null}

        <SubmitButton isPending={createScan.isPending}>Start scan</SubmitButton>
      </form>
    </Form>
  );
}
