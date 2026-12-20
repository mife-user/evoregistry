{{- define "evoregistry.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "evoregistry.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "evoregistry.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
app.kubernetes.io/name: {{ include "evoregistry.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "evoregistry.selectorLabels" -}}
app.kubernetes.io/name: {{ include "evoregistry.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "evoregistry.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "evoregistry.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "evoregistry.image" -}}
{{- $img := default dict .Values.image -}}
{{- $repo := default "ghcr.io/evoregistry/evoregistry" $img.repository -}}
{{- if $img.digest -}}
{{- printf "%s@%s" $repo $img.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (default .Chart.AppVersion $img.tag) -}}
{{- end -}}
{{- end -}}

{{- define "evoregistry.controlPlaneImage" -}}
{{- $img := default dict .Values.image -}}
{{- $cp := default dict .Values.controlPlaneImage -}}
{{- if $cp.repository -}}
{{- if $cp.digest -}}
{{- printf "%s@%s" $cp.repository $cp.digest -}}
{{- else -}}
{{- printf "%s:%s" $cp.repository (default (default .Chart.AppVersion $img.tag) $cp.tag) -}}
{{- end -}}
{{- else -}}
{{- include "evoregistry.image" . -}}
{{- end -}}
{{- end -}}
