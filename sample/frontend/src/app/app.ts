import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterOutlet } from '@angular/router';
import { HeaderComponent } from './shared/layout/header.component';
import { RequestInspectorComponent } from './shared/request-inspector/request-inspector.component';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [CommonModule, RouterOutlet, HeaderComponent, RequestInspectorComponent],
  templateUrl: './app.html',
  styleUrl: './app.css'
})
export class App {}
