<template>
	<n-modal
		:show="!!row"
		preset="card"
		style="width: min(480px, 94vw)"
		:title="t('mailbox.setup.title')"
		@update:show="close">
		<n-flex v-if="row" vertical :size="14">
			<n-select v-model:value="device" :options="devices" />
			<div>
				<div>{{ displayName }}</div>
				<div>{{ t('mailbox.columns.username') }} — {{ row.username }}</div>
			</div>
			<n-form-item :label="t('mailbox.setup.host')" :show-feedback="false">
				<n-input v-model:value="host" />
			</n-form-item>
			<n-grid :cols="2" :x-gap="12">
				<n-gi>
					<n-form-item label="IMAP (SSL)" :show-feedback="false">
						<n-input-number v-model:value="imaps" :min="1" :max="65535" :precision="0" />
					</n-form-item>
				</n-gi>
				<n-gi>
					<n-form-item label="SMTP (STARTTLS)" :show-feedback="false">
						<n-input-number v-model:value="submission" :min="1" :max="65535" :precision="0" />
					</n-form-item>
				</n-gi>
			</n-grid>
			<n-checkbox v-model:checked="includePassword" :disabled="!hasPassword">
				{{ t('mailbox.setup.include') }}
			</n-checkbox>
			<n-alert :type="includePassword ? 'warning' : 'info'">
				{{ includePassword ? t('mailbox.setup.warning') : t('mailbox.setup.prompt') }}
			</n-alert>
			<div v-if="!apple">{{ steps }}</div>
			<n-alert v-if="failed" type="error">{{ t('mailbox.setup.error') }}</n-alert>
			<n-button type="primary" :disabled="!host.trim() || !imaps || !submission" @click="download">
				{{ t('common.actions.download') }} {{ apple ? '.mobileconfig' : '.txt' }}
			</n-button>
		</n-flex>
	</n-modal>
</template>

<script setup lang="ts">
import { useSettingsStore } from '@/views/settings/common/store'
import type { MailBox } from '../interface'
import { buildProfile } from '../deviceSetup'

const { t } = useI18n()
const settings = useSettingsStore()
const devices = ['iPhone/iPad', 'Mac', 'Windows', 'Android'].map(label => ({ label, value: label }))
const row = shallowRef<MailBox>()
const host = ref('')
const imaps = ref<number | null>(993)
const submission = ref<number | null>(587)
const device = ref(devices[0].value)
const includePassword = ref(false)
const failed = ref(false)
const displayName = computed(() => row.value?.full_name?.trim() || row.value?.username || '')
const hasPassword = computed(() => !!row.value?.password && row.value.password !== '--')
const apple = computed(() => device.value === 'iPhone/iPad' || device.value === 'Mac')
const steps = computed(() => device.value === 'Windows' ? t('mailbox.setup.windows') : t('mailbox.setup.android'))

function open(mailbox: MailBox) {
	row.value = mailbox
	host.value = mailbox.mx?.trim().replace(/\.$/, '') || 'mail.' + mailbox.domain.replace(/^mail\./, '')
	imaps.value = settings.mailPorts?.imaps || 993
	submission.value = settings.mailPorts?.submission || 587
	device.value = devices[0].value
	includePassword.value = hasPassword.value
	failed.value = false
}

function close() {
	row.value = undefined
}

async function download() {
	const mailbox = row.value
	if (!mailbox || !imaps.value || !submission.value || !host.value.trim()) return
	const email = mailbox.username
	const password = includePassword.value && hasPassword.value ? mailbox.password : undefined
	const server = host.value.trim()
	const isProfile = apple.value
	try {
		const content = isProfile
			? await buildProfile({
					email, name: displayName.value, host: server, password,
					imaps: imaps.value, submission: submission.value,
				})
			: [
					displayName.value,
					`${t('mailbox.columns.username')}: ${email}`,
					password ? `${t('mailbox.columns.password')}: ${password}` : t('mailbox.setup.prompt'),
					`IMAP (SSL): ${server}:${imaps.value}`,
					`SMTP (STARTTLS): ${server}:${submission.value}`,
					'',
					steps.value,
				].join('\r\n')
		if (row.value !== mailbox) return
		const type = isProfile ? 'application/x-apple-aspen-config' : 'text/plain;charset=utf-8'
		const url = URL.createObjectURL(new Blob([content], { type }))
		const link = document.createElement('a')
		link.href = url
		link.download = email + (isProfile ? '.mobileconfig' : '-setup.txt')
		setTimeout(() => URL.revokeObjectURL(url), 1000)
		link.click()
		close()
	} catch {
		failed.value = true
	}
}

defineExpose({ open })
</script>
