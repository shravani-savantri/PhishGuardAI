import React from 'react';
import { ToastProvider } from './context/ToastContext';
import { NavigationProvider, useNavigation } from './context/NavigationContext';
import { MainLayout } from './components/layout/MainLayout';
import { DashboardPage } from './pages/DashboardPage';
import { EmailAnalyzerPage } from './pages/EmailAnalyzerPage';
import { ScreenshotAnalyzerPage } from './pages/ScreenshotAnalyzerPage';
import { WebsiteAnalyzerPage } from './pages/WebsiteAnalyzerPage';
import { FileAnalyzerPage } from './pages/FileAnalyzerPage';
import { AssistantPage } from './pages/AssistantPage';
import { HistoryPage } from './pages/HistoryPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';

const AppContent: React.FC = () => {
  const { currentPage } = useNavigation();

  const renderPage = () => {
    switch (currentPage) {
      case 'dashboard':
        return <DashboardPage />;
      case 'email':
        return <EmailAnalyzerPage />;
      case 'screenshot':
        return <ScreenshotAnalyzerPage />;
      case 'website':
        return <WebsiteAnalyzerPage />;
      case 'file':
        return <FileAnalyzerPage />;
      case 'assistant':
        return <AssistantPage />;
      case 'history':
        return <HistoryPage />;
      case 'reports':
        return <ReportsPage />;
      case 'settings':
        return <SettingsPage />;
      default:
        return <DashboardPage />;
    }
  };

  return <MainLayout>{renderPage()}</MainLayout>;
};

export default function App() {
  return (
    <ToastProvider>
      <NavigationProvider>
        <AppContent />
      </NavigationProvider>
    </ToastProvider>
  );
}
