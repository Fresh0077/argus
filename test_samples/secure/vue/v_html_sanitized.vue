<template>
  <div v-html="safeHtml"></div>
</template>

<script setup lang="ts">
import DOMPurify from 'dompurify';
import { computed } from 'vue';
import { useRoute } from 'vue-router';

const route = useRoute();
const safeHtml = computed(() => DOMPurify.sanitize(String(route.query.content ?? '')));
</script>
