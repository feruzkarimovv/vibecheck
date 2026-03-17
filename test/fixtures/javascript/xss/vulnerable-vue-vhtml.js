// Vue component rendering user-controlled HTML via v-html
export default {
  name: 'CommentList',
  props: ['comments'],
  template: `
    <div class="comments">
      <div v-for="comment in comments" :key="comment.id" class="comment">
        <span class="author">{{ comment.author }}</span>
        <div class="body" v-html="comment.body"></div>
        <div class="signature" v-html="comment.userSignature"></div>
      </div>
    </div>
  `,
};
