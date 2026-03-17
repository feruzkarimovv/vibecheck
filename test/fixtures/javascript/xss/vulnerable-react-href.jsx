import React from 'react';

function UserProfile({ user }) {
  return (
    <div className="profile">
      <h2>{user.name}</h2>
      {/* Vulnerable: user-controlled URL can use javascript: protocol */}
      <a href={user.website}>Visit website</a>
      <a href={user.socialLink}>Social profile</a>
    </div>
  );
}

function LinkList({ links }) {
  return (
    <ul>
      {links.map((link) => (
        <li key={link.id}>
          <a href={link.url}>{link.label}</a>
        </li>
      ))}
    </ul>
  );
}

export default UserProfile;
