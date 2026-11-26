import React, { createContext, useContext, useState } from 'react';
import type { PageId, AnalysisRecord } from '../types';

interface NavigationContextValue {
  currentPage: PageId;
  setCurrentPage: (page: PageId) => void;
  selectedAnalysis: AnalysisRecord | null;
  setSelectedAnalysis: (analysis: AnalysisRecord | null) => void;
  navigateToAssistantWithAnalysis: (analysis: AnalysisRecord) => void;
  globalSearchQuery: string;
  setGlobalSearchQuery: (query: string) => void;
}

const NavigationContext = createContext<NavigationContextValue | undefined>(undefined);

export const NavigationProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [currentPage, setCurrentPage] = useState<PageId>('dashboard');
  const [selectedAnalysis, setSelectedAnalysis] = useState<AnalysisRecord | null>(null);
  const [globalSearchQuery, setGlobalSearchQuery] = useState<string>('');

  const navigateToAssistantWithAnalysis = (analysis: AnalysisRecord) => {
    setSelectedAnalysis(analysis);
    setCurrentPage('assistant');
  };

  return (
    <NavigationContext.Provider
      value={{
        currentPage,
        setCurrentPage,
        selectedAnalysis,
        setSelectedAnalysis,
        navigateToAssistantWithAnalysis,
        globalSearchQuery,
        setGlobalSearchQuery,
      }}
    >
      {children}
    </NavigationContext.Provider>
  );
};

export const useNavigation = () => {
  const context = useContext(NavigationContext);
  if (!context) {
    throw new Error('useNavigation must be used within a NavigationProvider');
  }
  return context;
};
