import { defineStore, storeToRefs } from 'pinia'
import { differenceInDays } from 'date-fns'
import { formatTime, isObject } from '@/utils'
import { getSystemConfig } from '@/api/modules/settings/common'
import type { SystemInfo, PasswordStrength } from '../types/base'

export const useSettingsStore = defineStore('SettingsCommonStore', () => {
	const currentUsername = ref('')

	const passwordMismatch = ref(false)
	const passwordStrength = ref<PasswordStrength>({ level: 'weak', score: 0 })

	const currentPath = ref('')

	const securityForm = reactive({
		username: '',
		newPassword: '',
		confirmPassword: '',
		securityPath: '',
	})

	const networkForm = reactive({
		domain: '',
		sslEnabled: true,
		sslCert: '',
		sslKey: '',
	})

	const sslInfo = reactive({
		status: false,
		expireTime: '',
		expireDays: 0,
	})

	const currentDomain = ref('')

	// Keep public mail ports available after the settings form resets.
	const mailPorts = ref<SystemInfo['mail_ports']>()

	const currentPort = ref('')

	const portCommand = ref('')

	const currentTime = ref('')

	const timeCommand = ref('')

	const serverIp = ref('')

	const ipWhitelistEnable = ref(false)
	const ipWhitelistList = ref<{ id: number; ip: string }[]>([])

	const currentProxy = ref('')

	const apiInfo = reactive({
		api_doc_enabled: false,
		api_doc_url: '',
		api_token: '',
		swagger_url: '',
	})

	const blacklistConfig = ref({
		alert_enabled: false,
		auto_scan_enabled: false,
		alert_settings: {
			name: '',
			sender_email: '',
			smtp_password: '',
			smtp_server: '',
			smtp_port: 465,
			recipient_list: [] as string[],
		},
	})

	const checkPasswordStrength = () => {
		const password = securityForm.newPassword
		let score = 0

		if (password.length >= 8) score++
		if (password.match(/[a-z]/)) score++
		if (password.match(/[A-Z]/)) score++
		if (password.match(/[0-9]/)) score++
		if (password.match(/[^a-zA-Z0-9]/)) score++

		if (score <= 2) {
			passwordStrength.value = { level: 'weak', score }
		} else if (score <= 4) {
			passwordStrength.value = { level: 'medium', score }
		} else {
			passwordStrength.value = { level: 'strong', score }
		}
	}

	const retentionDays = ref(0)

	// 获取设置信息
	const getCommonConfig = async () => {
		const res = await getSystemConfig()
		if (isObject<SystemInfo>(res)) {
			mailPorts.value = res.mail_ports
			currentUsername.value = res.admin_username
			currentPath.value = res.safe_path
			currentDomain.value = res.billionmail_hostname
			serverIp.value = res.server_ip
			ipWhitelistEnable.value = res.ip_whitelist_enable
			ipWhitelistList.value = res.ip_whitelist

			retentionDays.value = res.retention_days

			if (res.manage_ports) {
				currentPort.value = `${res.manage_ports.https}`
				portCommand.value = res.manage_ports.command_https
			}
			if (res.manage_timezone) {
				currentTime.value = res.manage_timezone.timezone
				timeCommand.value = res.manage_timezone.command
			}
			if (res.ssl) {
				networkForm.sslCert = res.ssl.certPem
				networkForm.sslKey = res.ssl.privateKey
				sslInfo.status = res.ssl.status

				const expireDate = new Date(res.ssl.notAfter)
				sslInfo.expireTime = formatTime(expireDate, 'yyyy-MM-dd')
				sslInfo.expireDays = differenceInDays(expireDate, new Date())
			}
			if (res.reverse_proxy_domain) {
				currentProxy.value =
					res.reverse_proxy_domain.reverse_proxy || res.reverse_proxy_domain.current_url
			}

			if (res.api_doc_swagger) {
				apiInfo.api_doc_enabled = res.api_doc_swagger.api_doc_enabled
				apiInfo.api_doc_url = res.api_doc_swagger.api_doc_url
				apiInfo.api_token = res.api_doc_swagger.api_token
				apiInfo.swagger_url = res.api_doc_swagger.swagger_url
			}

			if (res.blacklist_config) {
				blacklistConfig.value = res.blacklist_config
			}
		}
	}

	const reset = () => {
		securityForm.username = ''
		securityForm.newPassword = ''
		securityForm.confirmPassword = ''
		securityForm.securityPath = ''
		networkForm.domain = ''
		networkForm.sslEnabled = true
		networkForm.sslCert = ''
		networkForm.sslKey = ''
		sslInfo.status = false
		sslInfo.expireTime = ''
		sslInfo.expireDays = 0
		currentPort.value = ''
		portCommand.value = ''
		currentTime.value = ''
		timeCommand.value = ''
		serverIp.value = ''
		passwordMismatch.value = false
		passwordStrength.value = { level: 'weak', score: 0 }
		apiInfo.api_doc_enabled = false
		apiInfo.api_doc_url = ''
		apiInfo.api_token = ''
		apiInfo.swagger_url = ''
		retentionDays.value = 0
	}

	return {
		// 状态
		currentUsername,
		currentPath,
		passwordMismatch,
		passwordStrength,
		securityForm,
		networkForm,
		sslInfo,
		currentDomain,
		mailPorts,
		currentPort,
		portCommand,
		currentTime,
		timeCommand,
		serverIp,
		ipWhitelistEnable,
		ipWhitelistList,
		currentProxy,
		apiInfo,
		blacklistConfig,
		retentionDays,

		// 方法
		checkPasswordStrength,
		getCommonConfig,
		reset,
	}
})

export const getSettingsStore = () => {
	const store = useSettingsStore()
	return {
		...store,
		...storeToRefs(store),
	}
}
