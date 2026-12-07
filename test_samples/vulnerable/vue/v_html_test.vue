<template>
  <div v-html="query"></div>
</template>

<script setup>
import { useRoute } from 'vue-router';
const route = useRoute();
const query = route.query.q;
</script>
