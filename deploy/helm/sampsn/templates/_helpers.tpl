{{- define "af.fullname" -}}{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "af.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}
{{- define "af.secretName" -}}{{ .Values.secrets.existingSecret | default (printf "%s-keys" (include "af.fullname" .)) }}{{- end -}}
{{- define "af.image" -}}
{{- $img := index .root.Values.image .name -}}
{{- if $img.digest -}}{{ $img.repository }}@{{ $img.digest }}{{- else -}}{{ $img.repository }}:{{ $img.tag | default .root.Chart.AppVersion }}{{- end -}}
{{- end -}}
{{- define "af.securityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
capabilities: { drop: ["ALL"] }
seccompProfile: { type: RuntimeDefault }
{{- end -}}

{{- define "af.pdpServiceAccount" -}}
{{- if .Values.pdp.serviceAccount.create -}}{{ .Values.pdp.serviceAccount.name | default (printf "%s-pdp" (include "af.fullname" .)) }}{{- else -}}{{ .Values.pdp.serviceAccount.name | default "default" }}{{- end -}}
{{- end -}}

{{/* spiffe-helper sidecar; args: root context, uid of the main container */}}
{{- define "af.spiffeHelper" -}}
- name: spiffe-helper
  image: "{{ .root.Values.pdp.spiffe.helper.image }}:{{ .root.Values.pdp.spiffe.helper.tag }}"
  args: ["-config", "/etc/spiffe-helper/helper.conf"]
  resources:
    requests: { cpu: 10m, memory: 16Mi }
    limits: { memory: 64Mi }
  securityContext:
    runAsUser: {{ .uid }}      # same user as the main container, so it can read the key file
    runAsGroup: {{ .uid }}
    {{- include "af.securityContext" .root | nindent 4 }}
  volumeMounts:
    - { name: spiffe-workload-api, mountPath: /spiffe-workload-api, readOnly: true }
    - { name: svid, mountPath: /svid }
    - { name: spiffe-helper-config, mountPath: /etc/spiffe-helper, readOnly: true }
{{- end -}}
{{- define "af.spiffeVolumes" -}}
- name: spiffe-workload-api
  csi: { driver: {{ .Values.pdp.spiffe.workloadApi.csiDriver | quote }}, readOnly: true }
- name: svid
  emptyDir: { medium: Memory, sizeLimit: 1Mi }
- name: spiffe-helper-config
  configMap: { name: {{ include "af.fullname" . }}-spiffe-helper }
{{- end -}}

{{- /* Postgres (database.enabled): env for one component. dict "root" . "prefix" "PDP" */}}
{{- define "af.dbEnv" -}}
{{- if .root.Values.database.enabled }}
- name: {{ .prefix }}_DATABASE_URL
  valueFrom: { secretKeyRef: { name: {{ include "af.secretName" .root }}, key: database-url } }
{{- if include "af.dbHasCa" .root }}
- { name: {{ .prefix }}_DATABASE_CA_FILE, value: /etc/action-firewall/db/ca.pem }
{{- end }}
{{- end }}
{{- end -}}
{{- define "af.dbHasCa" -}}{{ if or .Values.database.ca .Values.database.caInExistingSecret }}true{{ end }}{{- end -}}
{{- define "af.dbMount" -}}
{{- if and .Values.database.enabled (include "af.dbHasCa" .) }}
- { name: db-ca, mountPath: /etc/action-firewall/db, readOnly: true }
{{- end }}
{{- end -}}
{{- define "af.dbVolume" -}}
{{- if and .Values.database.enabled (include "af.dbHasCa" .) }}
- name: db-ca
  secret: { secretName: {{ include "af.secretName" . }}, items: [{ key: database-ca, path: ca.pem }] }
{{- end }}
{{- end -}}

{{- /* OpenTelemetry env for one component: dict "root" . "service" "<service.name>" */}}
{{- define "af.otelEnv" -}}
{{- with .root.Values.otel }}
{{- if .endpoint }}
# Defined before OTEL_RESOURCE_ATTRIBUTES, which refers to it.
- name: POD_NAME
  valueFrom: { fieldRef: { fieldPath: metadata.name } }
- { name: OTEL_EXPORTER_OTLP_ENDPOINT, value: {{ .endpoint | quote }} }
- { name: OTEL_EXPORTER_OTLP_PROTOCOL, value: http/protobuf }
- { name: OTEL_SERVICE_NAME, value: {{ $.service | quote }} }
- { name: OTEL_METRIC_EXPORT_INTERVAL, value: {{ .metricIntervalMs | int64 | toString | quote }} }
- name: OTEL_RESOURCE_ATTRIBUTES
  value: {{ printf "k8s.namespace.name=%s,k8s.pod.name=$(POD_NAME)%s" $.root.Release.Namespace (ternary (printf ",%s" .resourceAttributes) "" (ne .resourceAttributes "")) | quote }}
{{- range $k, $v := .env }}
- { name: {{ $k }}, value: {{ $v | quote }} }
{{- end }}
{{- end }}
{{- end }}
{{- end -}}
