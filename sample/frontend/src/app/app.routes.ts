import { Routes } from '@angular/router';

export const routes: Routes = [
  {
    path: '',
    loadComponent: () => import('./features/home/home.component').then(m => m.HomeComponent)
  },
  {
    path: 'explorer',
    loadComponent: () => import('./features/explorer/explorer.component').then(m => m.ExplorerComponent)
  },
  {
    path: 'auth',
    loadComponent: () => import('./features/explorer/explorer.component').then(m => m.ExplorerComponent)
  },
  {
    path: 'account',
    loadComponent: () => import('./features/explorer/explorer.component').then(m => m.ExplorerComponent)
  },
  {
    path: 'factors',
    loadComponent: () => import('./features/explorer/explorer.component').then(m => m.ExplorerComponent)
  },
  {
    path: 'sessions',
    loadComponent: () => import('./features/explorer/explorer.component').then(m => m.ExplorerComponent)
  },
  {
    path: 'admin',
    loadComponent: () => import('./features/explorer/explorer.component').then(m => m.ExplorerComponent)
  },
  {
    path: 'authz-lab',
    loadComponent: () => import('./features/explorer/explorer.component').then(m => m.ExplorerComponent)
  },
  {
    path: 'security-lab',
    loadComponent: () => import('./features/explorer/explorer.component').then(m => m.ExplorerComponent)
  },
  {
    path: 'limits',
    loadComponent: () => import('./features/explorer/explorer.component').then(m => m.ExplorerComponent)
  },
  {
    path: 'settings',
    loadComponent: () => import('./features/explorer/explorer.component').then(m => m.ExplorerComponent)
  },
  {
    path: '**',
    redirectTo: ''
  }
];
