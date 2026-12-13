<template>
	<!--
		邮件 HTML 来自模板、AI 输出、分组邮件设置等，不可信。srcdoc 的 iframe 默认与后台同源，
		不加 sandbox 时里面的脚本能读走 localStorage 里的登录 token。
		sandbox 不给 allow-scripts / allow-same-origin，只允许链接在新窗口打开。
	-->
	<iframe
		width="100%"
		:height="height"
		:srcdoc="value"
		sandbox="allow-popups allow-popups-to-escape-sandbox"
		:style="{ border: 'none', borderRadius: '4px' }">
	</iframe>
</template>

<script lang="ts" setup>
defineProps({
	value: {
		type: String,
		default: '',
	},
	height: {
		type: [String, Number],
		default: '100%',
	},
})
</script>

<style lang="scss" scoped></style>
