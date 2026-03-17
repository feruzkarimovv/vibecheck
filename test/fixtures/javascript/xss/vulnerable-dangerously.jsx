// Vulnerable: dangerouslySetInnerHTML with user input
import React from "react";

function UserProfile({ bio }) {
  return (
    <div>
      <h1>Profile</h1>
      <div dangerouslySetInnerHTML={{ __html: bio }} />
    </div>
  );
}

function Comment({ content }) {
  return <div dangerouslySetInnerHTML={{ __html: content }} />;
}

export { UserProfile, Comment };
