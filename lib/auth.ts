// ============================================================
// Vision Glass & Interior — NextAuth v5 Configuration
// ============================================================

import NextAuth from 'next-auth';
import Credentials from 'next-auth/providers/credentials';
import Google from 'next-auth/providers/google';
import dbConnect from '@/lib/db';
import User from '@/models/User';
import type { UserRole } from '@/types';

import { authConfig } from '@/lib/auth.config';

export const { handlers, auth, signIn, signOut } = NextAuth({
  ...authConfig,
  providers: [
    Google({
      clientId: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    }),
    Credentials({
      name: 'credentials',
      credentials: {
        email: { label: 'Email', type: 'email' },
        password: { label: 'Password', type: 'password' },
      },
      async authorize(credentials) {
        if (!credentials?.email || !credentials?.password) {
          throw new Error('Email and password are required');
        }

        await dbConnect();

        const user = await User.findOne({ email: credentials.email }).select(
          '+passwordHash'
        );

        if (!user) {
          throw new Error('Invalid email or password');
        }

        const isValid = await user.comparePassword(credentials.password as string);

        if (!isValid) {
          throw new Error('Invalid email or password');
        }

        return {
          id: user._id.toString(),
          name: user.name,
          email: user.email,
          role: user.role as UserRole,
          image: user.image,
        };
      },
    }),
  ],
  callbacks: {
    // Override the JWT callback from authConfig to refresh role from DB
    async jwt({ token, user, trigger }) {
      // On initial sign-in, store user info in the token
      if (user) {
        token.id = user.id as string;
        token.role = user.role as UserRole;
        token.roleRefreshedAt = Date.now();
      }

      // Periodically refresh role from DB to pick up admin changes
      // Refresh every 2 minutes so role changes propagate quickly
      const now = Date.now();
      const lastRefresh = (token.roleRefreshedAt as number) || 0;
      const TWO_MINUTES = 2 * 60 * 1000;

      if (token.id && (trigger === 'update' || now - lastRefresh > TWO_MINUTES)) {
        try {
          await dbConnect();
          const dbUser = await User.findById(token.id).select('role').lean();
          if (dbUser) {
            token.role = dbUser.role as UserRole;
          }
          token.roleRefreshedAt = now;
        } catch (error) {
          console.error('Failed to refresh user role from DB:', error);
          // Keep existing token role if DB lookup fails
        }
      }

      return token;
    },
    // Keep the session callback from authConfig
    async session({ session, token }) {
      if (token) {
        session.user.id = token.id as string;
        session.user.role = token.role as UserRole;
      }
      return session;
    },
    async signIn({ user, account }) {
      if (account?.provider === 'google') {
        await dbConnect();
        const existingUser = await User.findOne({ email: user.email });

        if (!existingUser) {
          const newUser = await User.create({
            name: user.name ?? 'User',
            email: user.email ?? '',
            passwordHash: 'oauth-no-password',
            role: 'user',
            image: user.image ?? undefined,
          });
          user.id = newUser._id?.toString() || '';
          user.role = newUser.role as UserRole;
        } else {
          user.id = existingUser._id?.toString() || '';
          user.role = existingUser.role as UserRole;
        }
      }
      return true;
    },
  },
});
